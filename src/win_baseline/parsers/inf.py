"""Security template INF files: `secedit /export` output and GPO GptTmpl.inf.

Layout handled:
  [Unicode] / [Version]      metadata, ignored
  [System Access]            Name = number or "string"
  [Event Audit]              Name = 0..3 (1 success, 2 failure)
  [Registry Values]          MACHINE\\Path\\Value=type,data  (type 1 SZ, 2 EXPAND_SZ, 3 BINARY, 4 DWORD, 7 MULTI_SZ)
  [Privilege Rights]         SeSomething = *S-1-...,Name,...
  any other section          kept generically as secedit:<section>!<key>
"""

from __future__ import annotations

from win_baseline.model import (
    REG_BINARY,
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_SZ,
    REG_TYPE_NAMES,
    ParsedSource,
    SetOp,
)
from win_baseline.sids import parse_principals
from win_baseline.util import decode_text, norm_reg_key

SKIP_SECTIONS = {"unicode", "version", "profile description"}


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return text[1:-1]
    return text


def _scalar(text: str) -> int | str:
    text = text.strip()
    try:
        return int(text, 10)
    except ValueError:
        return _unquote(text)


def split_sections(text: str) -> list[tuple[str, list[tuple[int, str]]]]:
    sections: list[tuple[str, list[tuple[int, str]]]] = []
    current: list[tuple[int, str]] | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = []
            sections.append((line[1:-1].strip(), current))
        elif current is not None:
            current.append((lineno, line))
    return sections


def _registry_value(spec: str) -> tuple[int, object, str]:
    vtype_text, _, data = spec.partition(",")
    vtype = int(vtype_text.strip())
    if vtype == REG_DWORD:
        return vtype, int(data.strip() or "0", 0), data
    if vtype == REG_MULTI_SZ:
        items = [_unquote(p) for p in data.split(",")] if data.strip() else []
        return vtype, tuple(i for i in items if i != ""), data
    if vtype == REG_BINARY:
        return vtype, bytes(int(p, 16) for p in data.replace(" ", "").split(",") if p), data
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return vtype, _unquote(data), data
    return vtype, data.strip(), data


def parse_inf(data: bytes, label: str, kind: str = "secedit-inf") -> ParsedSource:
    text, encoding = decode_text(data)
    src = ParsedSource(label=label, kind=kind, families={"secedit", "right"}, encoding=encoding)
    if kind == "secedit-inf" and encoding not in ("utf-16-le-bom", "utf-16-le"):
        src.warnings.append(f"expected UTF-16 LE for a secedit export, found {encoding}")
    for section, lines in split_sections(text):
        sec_lower = section.lower()
        if sec_lower in SKIP_SECTIONS:
            continue
        for lineno, line in lines:
            if "=" not in line:
                src.warnings.append(f"line {lineno}: no '=' in [{section}] entry")
                continue
            name, _, value = line.partition("=")
            name = name.strip()
            if sec_lower == "registry values":
                src.families.add("reg")
                key, _, vname = name.rpartition("\\")
                try:
                    vtype, parsed, raw = _registry_value(value)
                except ValueError:
                    src.warnings.append(f"line {lineno}: cannot parse registry value {value.strip()!r}")
                    continue
                src.ops.append(SetOp(f"reg:{norm_reg_key(key)}!{vname}", parsed, REG_TYPE_NAMES.get(vtype, str(vtype)), raw.strip()))
            elif sec_lower == "privilege rights":
                src.ops.append(SetOp(f"right:{name}", parse_principals(value), "", value.strip()))
            else:
                src.ops.append(SetOp(f"secedit:{section}!{name}", _scalar(value), "", value.strip()))
    return src


# ---------------------------------------------------------------- writer


def _format_registry_value(vtype: int, value: object) -> str:
    if vtype == REG_DWORD:
        return f"{vtype},{int(value)}"  # type: ignore[arg-type]
    if vtype == REG_MULTI_SZ:
        return f"{vtype}," + ",".join(value)  # type: ignore[arg-type]
    if vtype == REG_BINARY:
        return f"{vtype}," + ",".join(f"{b:02x}" for b in value)  # type: ignore[union-attr]
    return f'{vtype},"{value}"'


def render_inf(
    system_access: dict[str, int | str] | None = None,
    event_audit: dict[str, int] | None = None,
    registry_values: list[tuple[str, str, int, object]] | None = None,
    privilege_rights: dict[str, list[str]] | None = None,
    extra_sections: dict[str, dict[str, str]] | None = None,
) -> str:
    """Render a security template in the shape secedit writes (CRLF line endings)."""
    lines = ["[Unicode]", "Unicode=yes"]
    if system_access:
        lines.append("[System Access]")
        for k, v in system_access.items():
            lines.append(f'{k} = "{v}"' if isinstance(v, str) else f"{k} = {v}")
    if event_audit:
        lines.append("[Event Audit]")
        lines += [f"{k} = {v}" for k, v in event_audit.items()]
    if registry_values:
        lines.append("[Registry Values]")
        for key, name, vtype, value in registry_values:
            key_text = norm_reg_key(key).replace("HKLM", "MACHINE", 1).replace("HKCU", "USER", 1)
            lines.append(f"{key_text}\\{name}={_format_registry_value(vtype, value)}")
    if privilege_rights is not None:
        lines.append("[Privilege Rights]")
        lines += [f"{k} = {','.join(v)}" for k, v in privilege_rights.items()]
    for section, entries in (extra_sections or {}).items():
        lines.append(f"[{section}]")
        lines += [f"{k} = {v}" for k, v in entries.items()]
    lines += ["[Version]", 'signature="$CHICAGO$"', "Revision=1"]
    return "\r\n".join(lines) + "\r\n"


def encode_utf16_bom(text: str) -> bytes:
    return b"\xff\xfe" + text.encode("utf-16-le")
