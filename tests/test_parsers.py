import struct

import pytest

from win_baseline.model import DeleteKeyOp, DeleteValueOp, SetOp
from win_baseline.parsers import detect_kind, load_file
from win_baseline.parsers.auditcsv import AuditCsvError, parse_audit_csv, render_audit_csv
from win_baseline.parsers.inf import encode_utf16_bom, parse_inf, render_inf
from win_baseline.parsers.pol import PolParseError, build_pol, parse_pol
from win_baseline.parsers.regfile import RegParseError, encode_reg, parse_reg, render_reg
from win_baseline.util import decode_text


def sets(src):
    return {op.path: op.value for op in src.ops if isinstance(op, SetOp)}


# ---------------------------------------------------------------- encodings


def test_decode_text_bom_variants():
    assert decode_text(b"\xff\xfe" + "[Unicode]".encode("utf-16-le")) == ("[Unicode]", "utf-16-le-bom")
    assert decode_text(b"\xef\xbb\xbfabc") == ("abc", "utf-8-bom")
    assert decode_text("[x]".encode("utf-16-le"))[1] == "utf-16-le"
    assert decode_text(b"plain") == ("plain", "utf-8")
    assert decode_text(b"caf\xe9")[1] == "cp1252"


# ---------------------------------------------------------------- INF

SECEDIT = (
    "[Unicode]\r\nUnicode=yes\r\n"
    '[System Access]\r\nMinimumPasswordLength = 14\r\nNewAdministratorName = "LocalAdmin"\r\n'
    "[Event Audit]\r\nAuditLogonEvents = 3\r\n"
    "[Registry Values]\r\n"
    "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,5\r\n"
    'MACHINE\\Software\\Example\\Text=1,"hello"\r\n'
    "MACHINE\\Software\\Example\\List=7,alpha,beta\r\n"
    "[Privilege Rights]\r\n"
    "SeDebugPrivilege = *S-1-5-32-544\r\n"
    "SeNetworkLogonRight = Everyone,*S-1-5-32-545,Backup Operators,*S-1-5-21-1111111111-2222222222-3333333333-1105\r\n"
    "SeTcbPrivilege = \r\n"
    '[Version]\r\nsignature="$CHICAGO$"\r\nRevision=1\r\n'
)


def test_inf_utf16_bom_and_sections():
    src = parse_inf(encode_utf16_bom(SECEDIT), "secedit.inf")
    assert src.encoding == "utf-16-le-bom"
    assert not src.warnings
    v = sets(src)
    assert v["secedit:System Access!MinimumPasswordLength"] == 14
    assert v["secedit:System Access!NewAdministratorName"] == "LocalAdmin"
    assert v["secedit:Event Audit!AuditLogonEvents"] == 3
    assert v["reg:HKLM\\System\\CurrentControlSet\\Control\\Lsa!LmCompatibilityLevel"] == 5
    assert v["reg:HKLM\\Software\\Example!Text"] == "hello"
    assert v["reg:HKLM\\Software\\Example!List"] == ("alpha", "beta")
    assert "reg" in src.families


def test_inf_user_rights_sid_and_name_normalize_to_sids():
    v = sets(parse_inf(encode_utf16_bom(SECEDIT), "secedit.inf"))
    net = v["right:SeNetworkLogonRight"]
    assert net == frozenset({"S-1-1-0", "S-1-5-32-545", "S-1-5-32-551", "S-1-5-21-1111111111-2222222222-3333333333-1105"})
    assert v["right:SeDebugPrivilege"] == frozenset({"S-1-5-32-544"})
    assert v["right:SeTcbPrivilege"] == frozenset()


def test_inf_unknown_name_is_kept_as_name():
    src = parse_inf(encode_utf16_bom("[Privilege Rights]\r\nSeBackupPrivilege = SvcBackup\r\n"), "x.inf")
    assert sets(src)["right:SeBackupPrivilege"] == frozenset({"name:svcbackup"})


def test_inf_without_bom_warns():
    src = parse_inf(SECEDIT.encode("utf-8"), "plain.inf")
    assert any("UTF-16" in w for w in src.warnings)
    assert sets(src)["secedit:System Access!MinimumPasswordLength"] == 14


def test_inf_round_trip(tmp_path):
    text = render_inf(
        system_access={"MinimumPasswordLength": 12, "NewGuestName": "Visitor"},
        event_audit={"AuditLogonEvents": 3},
        registry_values=[("HKLM\\Software\\Example", "Flag", 4, 1), ("HKLM\\Software\\Example", "Multi", 7, ("a", "b"))],
        privilege_rights={"SeDebugPrivilege": ["*S-1-5-32-544"]},
    )
    path = tmp_path / "rt.inf"
    path.write_bytes(encode_utf16_bom(text))
    src = load_file(path, tmp_path)
    assert src.label == "rt.inf"
    v = sets(src)
    assert v["secedit:System Access!NewGuestName"] == "Visitor"
    assert v["reg:HKLM\\Software\\Example!Multi"] == ("a", "b")
    assert v["right:SeDebugPrivilege"] == frozenset({"S-1-5-32-544"})


# ---------------------------------------------------------------- .reg

V5 = (
    "Windows Registry Editor Version 5.00\r\n\r\n"
    "; a comment\r\n"
    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example]\r\n"
    '@="default value"\r\n'
    '"Quoted"="say \\"hi\\" C:\\\\dir\\\\"\r\n'
    '"Count"=dword:0000000a\r\n'
    '"Path"=hex(2):25,00,50,00,41,00,54,00,48,00,25,00,00,00\r\n'
    '"Multi"=hex(7):61,00,00,00,62,00,63,00,00,00,00,00\r\n'
    '"Big"=hex(b):01,00,00,00,01,00,00,00\r\n'
    '"Bin"=hex:de,ad,\\\r\n  be,ef\r\n'
    '"Gone"=-\r\n\r\n'
    "[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Old]\r\n"
)


def test_reg_v5_value_types_and_deletions():
    src = parse_reg(encode_reg(V5, 5), "a.reg")
    assert not src.warnings
    v = sets(src)
    base = "reg:HKLM\\SOFTWARE\\Example!"
    assert v[base] == "default value"
    assert v[base + "Quoted"] == 'say "hi" C:\\dir\\'
    assert v[base + "Count"] == 10
    assert v[base + "Path"] == "%PATH%"
    assert v[base + "Multi"] == ("a", "bc")
    assert v[base + "Big"] == 0x1_0000_0001
    assert v[base + "Bin"] == bytes.fromhex("deadbeef")
    assert DeleteValueOp(base + "Gone") in src.ops
    assert DeleteKeyOp("HKLM\\SOFTWARE\\Old") in src.ops
    types = {op.path: op.vtype for op in src.ops if isinstance(op, SetOp)}
    assert types[base + "Path"] == "REG_EXPAND_SZ" and types[base + "Multi"] == "REG_MULTI_SZ" and types[base + "Big"] == "REG_QWORD"


def test_reg_line_continuation_inside_hex_only():
    text = (
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\X]\r\n"
        '"Long"=hex(7):61,00,62,00,\\\r\n  63,00,00,00,\\\r\n  64,00,00,00,00,00\r\n'
        '"Trailing"="ends with backslash\\\\"\r\n'
        '"After"=dword:00000001\r\n'
    )
    v = sets(parse_reg(encode_reg(text, 5), "c.reg"))
    assert v["reg:HKCU\\Software\\X!Long"] == ("abc", "d")
    assert v["reg:HKCU\\Software\\X!Trailing"] == "ends with backslash\\"
    assert v["reg:HKCU\\Software\\X!After"] == 1


def test_regedit4_strings_are_single_byte():
    text = 'REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n"E"=hex(2):25,54,45,4d,50,25,00\r\n"M"=hex(7):61,00,62,00,00\r\n'
    src = parse_reg(encode_reg(text, 4), "v4.reg")
    assert src.encoding == "utf-8"
    v = sets(src)
    assert v["reg:HKLM\\SOFTWARE\\X!E"] == "%TEMP%"
    assert v["reg:HKLM\\SOFTWARE\\X!M"] == ("a", "b")


def test_reg_requires_header():
    with pytest.raises(RegParseError):
        parse_reg(b'[HKEY_LOCAL_MACHINE\\X]\r\n"a"=dword:1\r\n', "bad.reg")


def test_reg_bad_line_is_a_warning_not_a_crash():
    text = 'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\X]\r\n"a"=dword:zz\r\n"b"=dword:00000002\r\n'
    src = parse_reg(encode_reg(text), "w.reg")
    assert src.warnings and sets(src)["reg:HKLM\\X!b"] == 2


@pytest.mark.parametrize("version", [5, 4])
def test_reg_round_trip(tmp_path, version):
    values = [
        ("", 1, "default"),
        ("Str", 1, 'quote " and \\ slash'),
        ("Dw", 4, 0xFFFFFFFF),
        ("Qw", 11, 2**40 + 5),
        ("Exp", 2, "%SystemRoot%\\system32"),
        ("Multi", 7, tuple(f"server-{i:02d}.example.com" for i in range(8))),
        ("Bin", 3, bytes(range(60))),
        ("Del", None, None),
    ]
    text = render_reg(
        [("HKEY_LOCAL_MACHINE\\SOFTWARE\\RoundTrip", values)], version=version, delete_keys=["HKEY_LOCAL_MACHINE\\SOFTWARE\\Gone"]
    )
    assert "\\\r\n  " in text  # long hex values were wrapped with continuations
    path = tmp_path / f"rt{version}.reg"
    path.write_bytes(encode_reg(text, version))
    src = load_file(path, tmp_path)
    v = sets(src)
    for name, vtype, value in values:
        key = f"reg:HKLM\\SOFTWARE\\RoundTrip!{name}"
        if vtype is None:
            assert DeleteValueOp(key) in src.ops
        else:
            assert v[key] == value
    assert DeleteKeyOp("HKLM\\SOFTWARE\\Gone") in src.ops


# ---------------------------------------------------------------- Registry.pol


def _entry(key, value, vtype, data):
    w = lambda s: s.encode("utf-16-le")  # noqa: E731
    return (
        w("[")
        + w(key + "\0")
        + w(";")
        + w(value + "\0")
        + w(";")
        + struct.pack("<I", vtype)
        + w(";")
        + struct.pack("<I", len(data))
        + w(";")
        + data
        + w("]")
    )


def test_pol_hand_built_bytes_follow_documented_layout():
    data = struct.pack("<II", 0x67655250, 1) + _entry("Software\\Policies\\X", "Flag", 4, (1).to_bytes(4, "little"))
    assert data[:4] == b"PReg"
    src = parse_pol(data, "Registry.pol")
    assert sets(src) == {"reg:HKLM\\Software\\Policies\\X!Flag": 1}
    assert parse_pol(data, "u.pol", hive="HKCU").ops[0].path.startswith("reg:HKCU\\")


def test_pol_types_and_special_values():
    entries = [
        ("Software\\Policies\\X", "Sz", 1, "text"),
        ("Software\\Policies\\X", "Exp", 2, "%windir%"),
        ("Software\\Policies\\X", "Multi", 7, ("a", "b")),
        ("Software\\Policies\\X", "Q", 11, 7),
        ("Software\\Policies\\X", "Bin", 3, b"\x00\x01"),
        ("Software\\Policies\\X", "**del.Old", 1, " "),
        ("Software\\Policies\\Y", "**delvals.", 1, " "),
        ("Software\\Policies\\Y", "Kept", 4, 1),
        ("Software\\Policies\\Z", "**DeleteValues", 1, "A;B"),
        ("Software\\Policies\\Z", "**DeleteKeys", 1, "Sub1;Sub2"),
        ("Software\\Policies\\Z", "**SecureKey", 4, 1),
        ("Software\\Policies\\Empty", "", 0, b""),
    ]
    src = parse_pol(build_pol(entries), "Registry.pol")
    v = sets(src)
    assert v["reg:HKLM\\Software\\Policies\\X!Sz"] == "text"
    assert v["reg:HKLM\\Software\\Policies\\X!Multi"] == ("a", "b")
    assert v["reg:HKLM\\Software\\Policies\\X!Q"] == 7
    assert v["reg:HKLM\\Software\\Policies\\X!Bin"] == b"\x00\x01"
    assert DeleteValueOp("reg:HKLM\\Software\\Policies\\X!Old") in src.ops
    assert DeleteKeyOp("HKLM\\Software\\Policies\\Y", subkeys=False) in src.ops
    assert DeleteValueOp("reg:HKLM\\Software\\Policies\\Z!A") in src.ops and DeleteValueOp("reg:HKLM\\Software\\Policies\\Z!B") in src.ops
    assert DeleteKeyOp("HKLM\\Software\\Policies\\Z\\Sub2") in src.ops
    assert not any("SecureKey" in getattr(op, "path", "") for op in src.ops)
    # DelVals comes before Kept in file order, so Kept is still an op after it
    ops = src.ops
    assert ops.index(DeleteKeyOp("HKLM\\Software\\Policies\\Y", subkeys=False)) < next(
        i for i, op in enumerate(ops) if isinstance(op, SetOp) and op.path.endswith("!Kept")
    )


@pytest.mark.parametrize(
    "data",
    [
        b"PReg",
        struct.pack("<II", 0x12345678, 1),
        struct.pack("<II", 0x67655250, 2),
        struct.pack("<II", 0x67655250, 1) + "[".encode("utf-16-le") + "Key".encode("utf-16-le"),
        build_pol([("K", "V", 4, 1)])[:-6],
    ],
)
def test_pol_rejects_malformed(data):
    with pytest.raises(PolParseError):
        parse_pol(data, "bad.pol")


def test_detect_kind(tmp_path):
    assert detect_kind(tmp_path / "x", build_pol([])) == "registry-pol"
    assert detect_kind(tmp_path / "x.reg", encode_reg("Windows Registry Editor Version 5.00\r\n")) == "reg"
    assert detect_kind(tmp_path / "GptTmpl.inf", encode_utf16_bom("[Unicode]\r\n")) == "gpttmpl-inf"
    assert detect_kind(tmp_path / "a.csv", render_audit_csv([]).encode()) == "auditpol-csv"


# ---------------------------------------------------------------- auditpol CSV


def test_audit_csv_parse_and_round_trip():
    text = render_audit_csv(
        [
            ("Logon", "{00000000-0000-4000-8000-000000000001}", 3),
            ("Process Creation", "{00000000-0000-4000-8000-000000000002}", 1),
        ],
        options={"CrashOnAuditFail": "0"},
    )
    text += "WS-EXAMPLE-01,User,Logon,{00000000-0000-4000-8000-000000000001},Failure,,2\r\n"
    src = parse_audit_csv(("\ufeff" + text).encode("utf-8"), "audit.csv")
    v = sets(src)
    assert v["audit:Logon"] == 3  # the per-user row is skipped
    assert v["audit:Process Creation"] == 1
    assert v["auditopt:CrashOnAuditFail"] == "0"


def test_audit_csv_falls_back_to_inclusion_text():
    text = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n"
    text += "WS,System,Logon,{00000000-0000-4000-8000-000000000001},Success and Failure,,\r\n"
    assert sets(parse_audit_csv(text.encode(), "a.csv"))["audit:Logon"] == 3


def test_audit_csv_rejects_other_csv():
    with pytest.raises(AuditCsvError):
        parse_audit_csv(b"a,b,c\r\n1,2,3\r\n", "x.csv")
