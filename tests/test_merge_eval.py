import json

import pytest
from helpers import LSA, write_audit, write_inf, write_manifest, write_pol, write_reg

from win_baseline.baseline import BaselineError, load_baseline, parse_baseline
from win_baseline.evaluate import compare, evaluate
from win_baseline.snapshot import SourceSpec, load_snapshot, parse_spec
from win_baseline.util import is_absolute_any, safe_join, setting_id

LM = "reg:HKLM\\System\\CurrentControlSet\\Control\\Lsa!LmCompatibilityLevel"


def _baseline(*controls):
    return parse_baseline({"baseline": {"name": "t"}, "control": list(controls)})


def ctl(cid, setting, op, expected, **kw):
    return {"id": cid, "title": cid, "setting": setting, "op": op, "expected": expected, "area": kw.pop("area", "A"), **kw}


# ---------------------------------------------------------------- precedence


def test_precedence_domain_beats_local_and_ou_beats_domain(tmp_path):
    local = write_reg(tmp_path / "local.reg", [(LSA, [("LmCompatibilityLevel", 4, 1)])])
    domain = write_pol(
        tmp_path / "dom" / "Machine" / "registry.pol", [("System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel", 4, 3)]
    )
    ou = write_pol(
        tmp_path / "ou" / "Machine" / "registry.pol", [("System\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel", 4, 5)]
    )
    # given out of order on purpose: precedence comes from the layer, not argument order
    snap = load_snapshot(specs=[SourceSpec(ou.parent.parent, "ou"), SourceSpec(local, "local"), SourceSpec(domain.parent.parent, "domain")])
    s = snap.settings[setting_id(LM)]
    assert s.value == 5 and s.layer == "ou"
    assert [h.layer for h in s.history] == ["local", "domain", "ou"]
    assert s.conflict


def test_same_layer_later_file_wins(tmp_path):
    a = write_reg(tmp_path / "a.reg", [(LSA, [("NoLMHash", 4, 0)])])
    b = write_reg(tmp_path / "b.reg", [(LSA, [("NoLMHash", 4, 1)])])
    snap = load_snapshot(specs=[SourceSpec(a), SourceSpec(b)])
    assert snap.settings[setting_id("reg:HKLM\\System\\CurrentControlSet\\Control\\Lsa!NoLMHash")].value == 1


def test_case_and_hive_alias_merge_to_one_setting(tmp_path):
    a = write_reg(tmp_path / "a.reg", [("HKEY_LOCAL_MACHINE\\SYSTEM\\currentcontrolset\\control\\LSA", [("nolmhash", 4, 0)])])
    inf = write_inf(tmp_path / "s.inf", registry_values=[("HKLM\\System\\CurrentControlSet\\Control\\Lsa", "NoLMHash", 4, 1)])
    snap = load_snapshot(specs=[SourceSpec(a), SourceSpec(inf)])
    matches = [k for k in snap.settings if k.endswith("!nolmhash")]
    assert len(matches) == 1 and snap.settings[matches[0]].value == 1


def test_higher_layer_delete_makes_setting_missing_with_provenance(tmp_path):
    local = write_reg(tmp_path / "l.reg", [(LSA, [("LmCompatibilityLevel", 4, 5)])])
    gpo = write_pol(
        tmp_path / "g" / "Machine" / "registry.pol",
        [("System\\CurrentControlSet\\Control\\Lsa", "**del.LmCompatibilityLevel", 1, " ")],
    )
    snap = load_snapshot(specs=[SourceSpec(local), SourceSpec(gpo.parent.parent, "domain")])
    report = evaluate(snap, _baseline(ctl("C1", LM, "at_least", 5)))
    r = report.results[0]
    assert r.status == "missing"
    assert [h.action for h in r.history] == ["set", "deleted"]
    assert "Deleted by" in r.explanation


def test_delvals_in_file_order_keeps_later_values(tmp_path):
    pol = write_pol(
        tmp_path / "g" / "Machine" / "registry.pol",
        [
            ("Software\\Policies\\X", "A", 4, 1),
            ("Software\\Policies\\X", "**delvals.", 1, " "),
            ("Software\\Policies\\X", "B", 4, 2),
        ],
    )
    snap = load_snapshot(specs=[SourceSpec(pol.parent.parent, "domain")])
    keys = {k.rpartition("!")[2] for k in snap.settings}
    assert keys == {"b"}


def test_reg_key_delete_removes_subtree(tmp_path):
    a = write_reg(
        tmp_path / "a.reg",
        [("HKEY_LOCAL_MACHINE\\SOFTWARE\\V", [("x", 4, 1)]), ("HKEY_LOCAL_MACHINE\\SOFTWARE\\V\\Sub", [("y", 4, 1)])],
    )
    b = write_reg(tmp_path / "b.reg", [], delete_keys=["HKEY_LOCAL_MACHINE\\SOFTWARE\\V"])
    snap = load_snapshot(specs=[SourceSpec(a), SourceSpec(b)])
    assert not snap.settings and len(snap.deleted) == 2


def test_user_hive_from_gpo_user_folder(tmp_path):
    pol = write_pol(tmp_path / "gpo" / "User" / "registry.pol", [("Software\\Policies\\X", "V", 4, 1)])
    snap = load_snapshot(specs=[SourceSpec(pol.parent.parent, "domain")])
    assert list(snap.settings) == ["reg:hkcu\\software\\policies\\x!v"]


def test_parse_spec_layers():
    assert parse_spec("domain=gpo").layer == "domain"
    assert parse_spec("gpo=gpo").layer == "domain"
    assert parse_spec("file.inf").layer == "local"
    assert parse_spec("weird=thing.inf").path.name == "weird=thing.inf"


# ---------------------------------------------------------------- manifest safety


@pytest.mark.parametrize("bad", ["C:\\Windows\\x.inf", "/etc/x.inf", "\\\\server\\share\\x.inf", "../outside.inf", "a/../../x.inf"])
def test_manifest_rejects_absolute_and_escaping_paths(tmp_path, bad):
    with pytest.raises(ValueError):
        safe_join(tmp_path, bad)


def test_is_absolute_any_checks_both_flavors():
    assert is_absolute_any("C:\\x") and is_absolute_any("/x") and is_absolute_any("D:relative")
    assert not is_absolute_any("local/secedit.inf") and not is_absolute_any("local\\secedit.inf")


def test_manifest_snapshot_labels_are_relative(tmp_path):
    write_inf(tmp_path / "m" / "local" / "secedit.inf", system_access={"MinimumPasswordLength": 14})
    write_manifest(tmp_path / "m", [{"layer": "local", "path": "local\\secedit.inf"}])
    snap = load_snapshot(tmp_path / "m")
    assert snap.name == "TEST-MACHINE"
    assert snap.sources[0].label == "local/secedit.inf"


# ---------------------------------------------------------------- comparisons and statuses


@pytest.mark.parametrize(
    "op,expected,value,ok",
    [
        ("equals", 1, 1, True),
        ("equals", 1, "1", True),
        ("equals", 1, 0, False),
        ("equals", "abc", "ABC", True),
        ("equals", 1, "x", None),
        ("at_least", 14, 15, True),
        ("at_least", 14, 8, False),
        ("at_most", 10, 11, False),
        ("between", [1, 10], 0, False),
        ("between", [1, 10], 10, True),
        ("one_of", [1, 2], 2, True),
        ("one_of", [1, 2], 0, False),
        ("bits_all", 3, 1, False),
        ("bits_all", 1, 3, True),
        ("at_least", 5, (1, 2), None),
    ],
)
def test_compare_ops(op, expected, value, ok):
    c = parse_baseline({"control": [ctl("X", "secedit:System Access!V", op, expected)]}).controls[0]
    assert compare(c, value) is ok


def test_sid_ops_accept_names_and_sids():
    b = parse_baseline(
        {
            "control": [
                ctl("A", "right:SeDebugPrivilege", "only_sids", ["Administrators"]),
                ctl("B", "right:SeNetworkLogonRight", "excludes_sids", ["*S-1-1-0", "Guests"]),
                ctl("C", "right:SeDenyNetworkLogonRight", "contains_sids", ["S-1-5-32-546"]),
            ]
        }
    )
    a, x, c = b.controls
    assert compare(a, frozenset({"S-1-5-32-544"})) is True
    assert compare(a, frozenset({"S-1-5-32-544", "S-1-5-21-1111111111-2222222222-3333333333-1105"})) is False
    assert compare(x, frozenset({"S-1-5-11"})) is True
    assert compare(x, frozenset({"S-1-1-0"})) is False
    assert compare(c, frozenset({"S-1-5-32-546", "S-1-5-113"})) is True
    assert compare(c, frozenset()) is False


def test_statuses_missing_unknown_and_rights_absent(tmp_path):
    inf = write_inf(tmp_path / "s.inf", system_access={"MinimumPasswordLength": 8}, privilege_rights={})
    b = _baseline(
        ctl("P", "secedit:System Access!MinimumPasswordLength", "at_least", 14, severity="high"),
        ctl("L", "secedit:System Access!LockoutBadCount", "between", [1, 10]),
        ctl("R1", "right:SeDebugPrivilege", "only_sids", ["S-1-5-32-544"]),
        ctl("R2", "right:SeDenyNetworkLogonRight", "contains_sids", ["S-1-5-32-546"]),
        ctl("A", "audit:Logon", "bits_all", 3, area="Audit"),
        ctl("G", LM, "at_least", 5, area="Reg"),
    )
    report = evaluate(load_snapshot(specs=[SourceSpec(inf)]), b)
    status = {r.control.id: r.status for r in report.results}
    assert status == {"P": "fail", "L": "missing", "R1": "pass", "R2": "fail", "A": "unknown", "G": "unknown"}
    areas = {a.area: a for a in report.areas}
    assert areas["Audit"].score is None
    assert areas["A"].score == 22  # weights: P high 3 fail, L medium 2 missing, R1 2 pass, R2 2 fail -> 2/9


def test_type_mismatch_is_unknown(tmp_path):
    reg = write_reg(tmp_path / "a.reg", [(LSA, [("LmCompatibilityLevel", 1, "five")])])
    report = evaluate(load_snapshot(specs=[SourceSpec(reg)]), _baseline(ctl("G", LM, "at_least", 5)))
    assert report.results[0].status == "unknown"


def test_audit_from_csv(tmp_path):
    csv = write_audit(tmp_path / "audit.csv", [("Logon", "{00000000-0000-4000-8000-000000000001}", 1)])
    report = evaluate(load_snapshot(specs=[SourceSpec(csv)]), _baseline(ctl("A", "audit:Logon", "bits_all", 3)))
    assert report.results[0].status == "fail" and report.results[0].current_display == "Success"


# ---------------------------------------------------------------- baseline loading


def test_bundled_baseline_loads_and_is_labelled_illustrative():
    b = load_baseline()
    assert len(b.controls) >= 25
    assert "illustrative" in b.name.lower() and "not an official benchmark" in b.description.lower()
    areas = {c.area for c in b.controls}
    for needed in (
        "Password policy",
        "Account lockout",
        "SMB signing",
        "User Account Control",
        "Audit policy",
        "Remote Desktop",
        "AutoRun",
        "PowerShell logging",
        "User rights",
    ):
        assert needed in areas
    for c in b.controls:
        assert c.reference.startswith("https://learn.microsoft.com/"), c.id
        assert c.rationale


def test_json_baseline(tmp_path):
    p = tmp_path / "b.json"
    doc = {"baseline": {"name": "j"}, "control": [{"id": "X", "title": "t", "setting": "secedit:S!A", "op": "equals", "expected": 1}]}
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert load_baseline(p).name == "j"


@pytest.mark.parametrize(
    "bad",
    [
        {"control": []},
        {"control": [ctl("X", "secedit:S!A", "nope", 1)]},
        {"control": [ctl("X", "secedit:S!A", "equals", 1), ctl("X", "secedit:S!B", "equals", 1)]},
        {"control": [ctl("X", "right:SeX", "equals", 1)]},
        {"control": [ctl("X", "secedit:S!A", "only_sids", ["S-1-1-0"])]},
        {"control": [ctl("X", "secedit:S!A", "between", [1])]},
        {"control": [ctl("X", "bogus:thing", "equals", 1)]},
        {"control": [ctl("X", "secedit:S!A", "equals", 1, severity="urgent")]},
    ],
)
def test_baseline_validation(bad):
    with pytest.raises(BaselineError):
        parse_baseline(bad)
