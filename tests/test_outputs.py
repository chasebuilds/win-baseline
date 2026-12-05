import csv
import io
import json
import re
from pathlib import Path

import pytest

from win_baseline.baseline import load_baseline, parse_baseline
from win_baseline.cli import main
from win_baseline.diff import baseline_diff, snapshot_drift
from win_baseline.evaluate import evaluate
from win_baseline.generate import generate, run_eval
from win_baseline.html import to_html
from win_baseline.parsers.inf import encode_utf16_bom, parse_inf
from win_baseline.parsers.regfile import parse_reg
from win_baseline.remediation import drafts
from win_baseline.report import to_csv, to_json, to_sarif, to_text
from win_baseline.snapshot import SourceSpec, load_snapshot, load_sources, merge, read_manifest

EM_DASH = chr(0x2014)


@pytest.fixture(scope="module")
def machines(tmp_path_factory):
    root = tmp_path_factory.mktemp("gen")
    return generate(root, seed=7, machines=4, compliant=1)


@pytest.fixture(scope="module")
def report(machines):
    return evaluate(load_snapshot(machines[-1]), load_baseline())


def _no_local_paths(text: str, *roots: Path):
    for root in roots:
        assert str(root) not in text
        assert root.as_posix() not in text
    assert not re.search(r"[A-Za-z]:\\\\?Users", text)
    assert EM_DASH not in text


# ---------------------------------------------------------------- SARIF


def test_sarif_shape(report, machines):
    doc = json.loads(to_sarif(report))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["tool"]["driver"]["name"] == "win-baseline"
    assert len(rules) == len(report.results) == len(run["results"])
    for res in run["results"]:
        rule = rules[res["ruleIndex"]]
        assert rule["id"] == res["ruleId"]
        assert res["kind"] in ("pass", "fail", "review")
        assert res["level"] in ("none", "note", "warning", "error")
        if res["kind"] == "pass":
            assert res["level"] == "none"
        assert res["message"]["text"]
        loc = res["locations"][0]
        assert loc["logicalLocations"][0]["fullyQualifiedName"]
        uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
        if uri:
            assert not uri.startswith("/") and ":" not in uri.split("/")[0]
    assert {r["kind"] for r in run["results"]} >= {"pass", "fail"}
    for rule in rules:
        assert rule["defaultConfiguration"]["level"] in ("note", "warning", "error")
        assert rule["helpUri"].startswith("https://learn.microsoft.com/")
    _no_local_paths(json.dumps(doc), machines[-1])


def test_json_csv_text_html(report, machines):
    data = json.loads(to_json(report))
    assert data["summary"]["controls"] == len(report.results)
    assert sum(data["summary"]["counts"].values()) == len(report.results)
    assert all(a["score"] is None or 0 <= a["score"] <= 100 for a in data["areas"])
    rows = list(csv.DictReader(io.StringIO(to_csv(report))))
    assert len(rows) == len(report.results) and rows[0]["id"].startswith("WB-")
    text = to_text(report, verbose=True)
    assert "DRAFTS" in text and "Score:" in text
    page = to_html(report)
    assert page.startswith("<!doctype html>")
    assert "prefers-color-scheme: dark" in page and 'data-theme="dark"' in page
    assert "<link" not in page and "<script src" not in page and "@import" not in page and "url(http" not in page
    assert "fonts.googleapis" not in page
    embedded = page.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0]
    assert json.loads(embedded)["snapshot"]["name"] == report.snapshot.name
    for out in (json.dumps(data), to_csv(report), text, page):
        _no_local_paths(out, machines[-1])


def test_html_escapes_hostile_strings():
    b = parse_baseline({"control": [{"id": "X", "title": "</script><b>x</b>", "setting": "secedit:S!A", "op": "equals", "expected": 1}]})
    from win_baseline.model import Snapshot

    page = to_html(evaluate(Snapshot("snap", [], {}, {}, set()), b))
    assert "</script><b>" not in page.split('<script id="data"', 1)[1].split("</script>", 1)[0]


# ---------------------------------------------------------------- drafts


def test_drafts_are_marked_and_parse(report):
    out = drafts(report)
    assert out, "the deviating machine should produce drafts"
    for name, body in out.items():
        assert "DRAFT" in body, name
    if "remediation-draft.reg" in out:
        src = parse_reg(b"\xff\xfe" + out["remediation-draft.reg"].encode("utf-16-le"), "d.reg")
        assert not src.warnings and src.ops
    if "remediation-draft.inf" in out:
        src = parse_inf(b"\xff\xfe" + out["remediation-draft.inf"].encode("utf-16-le"), "d.inf")
        assert not src.warnings


def test_draft_values_fix_the_findings(tmp_path, report, machines):
    """Layering the drafts on top of the snapshot (offline, as an OU layer) makes those controls pass."""
    out = drafts(report)
    for name in ("remediation-draft.reg", "remediation-draft.inf"):
        if name in out:
            (tmp_path / name).write_bytes(encode_utf16_bom(out[name]))
    _, specs = read_manifest(machines[-1])
    extra = [SourceSpec(p, "ou") for p in sorted(tmp_path.iterdir())]
    fixed = evaluate(merge(load_sources(specs + extra), "fixed"), load_baseline())
    after = {r.control.id: r.status for r in fixed.results}
    checked = 0
    for r in report.results:
        if r.status in ("fail", "missing") and r.control.family in ("reg", "secedit", "right"):
            assert after[r.control.id] == "pass", r.control.id
            checked += 1
    assert checked


# ---------------------------------------------------------------- drift and baseline diff


def test_drift_between_two_machines(machines):
    a, b = load_snapshot(machines[0]), load_snapshot(machines[-1])
    drift = snapshot_drift(a, b, load_baseline())
    assert drift.settings
    assert {c.change for c in drift.settings} <= {"added", "removed", "changed"}
    assert all(s.direction == "regressed" for s in drift.controls if s.before == "pass" and s.after == "fail")
    assert not snapshot_drift(a, a).settings


def test_baseline_diff_directions():
    base = {"baseline": {"name": "a"}}

    def b(*controls):
        return parse_baseline({**base, "control": list(controls)})

    def c(cid, setting, op, exp, sev="medium"):
        return {"id": cid, "title": cid, "setting": setting, "op": op, "expected": exp, "severity": sev}

    old = b(
        c("1", "secedit:S!Len", "at_least", 8),
        c("2", "secedit:S!Lock", "at_most", 10),
        c("3", "right:SeDebugPrivilege", "only_sids", ["S-1-5-32-544", "S-1-5-32-551"]),
        c("4", "secedit:S!Gone", "equals", 1),
        c("5", "audit:Logon", "bits_all", 3),
        c("6", "secedit:S!Sev", "equals", 1, "low"),
    )
    new = b(
        c("1", "secedit:S!Len", "at_least", 14),
        c("2", "secedit:S!Lock", "at_most", 20),
        c("3", "right:SeDebugPrivilege", "only_sids", ["S-1-5-32-544"]),
        c("5", "audit:Logon", "bits_all", 1),
        c("6", "secedit:S!Sev", "equals", 1, "high"),
        c("7", "secedit:S!New", "equals", 1),
    )
    got = {d.control_id: d.change for d in baseline_diff(old, new)}
    assert got == {"1": "stricter", "2": "looser", "3": "stricter", "4": "removed", "5": "looser", "6": "severity", "7": "added"}


# ---------------------------------------------------------------- generator and eval


def test_generate_is_deterministic(tmp_path):
    a = generate(tmp_path / "a", seed=3, machines=2, compliant=1)
    b = generate(tmp_path / "b", seed=3, machines=2, compliant=1)
    for x, y in zip(a, b):
        files_x = sorted(p.relative_to(x) for p in x.rglob("*") if p.is_file())
        files_y = sorted(p.relative_to(y) for p in y.rglob("*") if p.is_file())
        assert files_x == files_y
        for rel in files_x:
            assert (x / rel).read_bytes() == (y / rel).read_bytes(), rel
    secedit = (a[0] / "local" / "secedit.inf").read_bytes()
    assert secedit.startswith(b"\xff\xfe")
    assert (a[0] / "gpo").is_dir()


def test_compliant_machine_has_no_findings(machines):
    report = evaluate(load_snapshot(machines[0]), load_baseline())
    assert {r.status for r in report.results} == {"pass"}


def test_eval_small_and_ablation():
    good = run_eval([1], machines=4, compliant=1)
    assert good["overall"]["precision"] == 1.0 and good["overall"]["recall"] == 1.0
    assert good["compliant_machine_false_positives"] == 0
    naive = run_eval([1], machines=4, compliant=1, naive=True)
    assert naive["overall"]["status_accuracy"] < good["overall"]["status_accuracy"]


# ---------------------------------------------------------------- CLI


def test_cli_check_formats_and_fail_on(machines, tmp_path, capsys):
    m = str(machines[-1])
    for fmt in ("text", "json", "sarif", "csv", "html"):
        out = tmp_path / f"r.{fmt}"
        assert main(["check", "--snapshot", m, "--format", fmt, "-o", str(out)]) == 0
        assert out.stat().st_size > 0
    assert main(["check", "--snapshot", m, "--fail-on", "low", "--drafts", str(tmp_path / "drafts"), "-o", str(tmp_path / "x.txt")]) == 1
    assert (tmp_path / "drafts" / "DRAFTS-README.txt").is_file()
    assert main(["check", "--snapshot", str(machines[0]), "--fail-on", "low", "-o", str(tmp_path / "y.txt")]) == 0


def test_cli_sources_show_drift_and_errors(machines, tmp_path, capsys):
    m = machines[-1]
    assert (
        main(["check", "--source", str(m / "local" / "secedit.inf"), "--source", f"domain={m / 'gpo'}", "-o", str(tmp_path / "c.txt")]) == 0
    )
    assert main(["show", "--snapshot", str(m), "--format", "json", "-o", str(tmp_path / "s.json")]) == 0
    shown = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert shown["settings"]
    assert main(["drift", "--before-snapshot", str(machines[0]), "--after-snapshot", str(m), "--with-baseline"]) == 0
    assert "Drift:" in capsys.readouterr().out
    assert main(["check", "--source", str(tmp_path / "nope.inf")]) == 2
    assert main(["check"]) == 2


def test_cli_generate_and_baseline_diff(tmp_path, capsys):
    assert main(["generate", "--out", str(tmp_path / "g"), "--machines", "2", "--seed", "4"]) == 0
    out = capsys.readouterr().out
    assert str(tmp_path) not in out
    data = Path(__file__).resolve().parents[1] / "src" / "win_baseline" / "data" / "example_baseline.toml"
    assert main(["baseline-diff", str(data), str(data)]) == 0
    assert "same" in capsys.readouterr().out
