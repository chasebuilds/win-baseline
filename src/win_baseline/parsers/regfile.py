"""Registration entries (.reg) files, both "Windows Registry Editor Version 5.00" and REGEDIT4.

Handled: [key] and [-key] (delete key), "name"=... and @=... (default value),
"name"=- (delete value), "string", dword:, hex:, hex(N): for REG_NONE (0),
REG_SZ (1), REG_EXPAND_SZ (2), REG_BINARY (3), REG_DWORD (4), REG_DWORD_BIG_ENDIAN (5),
REG_MULTI_SZ (7) and REG_QWORD (b), backslash line continuations inside hex data,
and ';' comments. Version 5 files store strings inside hex(N) as UTF-16 LE;
REGEDIT4 files store them as single-byte text.
"""

from __future__ import annotations

from win_baseline.model import (
    REG_BINARY,
    REG_DWORD,
    REG_DWORD_BIG_ENDIAN,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_NONE,
    REG_QWORD,
    REG_SZ,
    REG_TYPE_NAMES,
    DeleteKeyOp,
    DeleteValueOp,
    ParsedSource,
    SetOp,
)
from win_baseline.util import decode_text, norm_reg_key

V5_HEADER = "Windows Registry Editor Version 5.00"
V4_HEADER = "REGEDIT4"


class RegParseError(ValueError):
    pass


def _read_quoted(text: str, start: int) -> tuple[str, int]:
    """Read a "quoted" string with \\ and \" escapes starting at text[start] == '"'."""
    out = []
    i = start + 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise RegParseError("unterminated string")


def _split_value_line(line: str) -> tuple[str, str] | None:
    stripped = line.lstrip()
    if stripped.startswith("@"):
        name, rest = "", stripped[1:]
    elif stripped.startswith('"'):
        name, end = _read_quoted(stripped, 0)
        rest = stripped[end:]
    else:
        return None
    rest = rest.lstrip()
    if not rest.startswith("="):
        return None
    return name, rest[1:].strip()


def _hex_bytes(text: str) -> bytes:
    cleaned = text.replace("\\", "").replace(" ", "").replace("\t", "").strip(",")
    if not cleaned:
        return b""
    try:
        return bytes(int(p, 16) for p in cleaned.split(","))
    except ValueError as exc:
        raise RegParseError(f"bad hex data: {text[:40]!r}") from exc


def _decode_string_bytes(raw: bytes, unicode: bool) -> str:
    text = raw.decode("utf-16-le", errors="replace") if unicode else raw.decode("cp1252", errors="replace")
    return text


def decode_value(data: str, unicode: bool) -> tuple[int, object] | None:
    """Return (type, python value) or None for a deletion ('-')."""
    data = data.strip()
    if data == "-":
        return None
    if data.startswith('"'):
        value, end = _read_quoted(data, 0)
        if data[end:].strip():
            raise RegParseError(f"trailing text after string: {data[end:]!r}")
        return REG_SZ, value
    lower = data.lower()
    if lower.startswith("dword:"):
        return REG_DWORD, int(data[6:].strip(), 16)
    if lower.startswith("hex"):
        head, sep, body = data.partition(":")
        if not sep:
            raise RegParseError(f"bad hex value: {data[:40]!r}")
        if head.lower() == "hex":
            vtype = REG_BINARY
        elif head.lower().startswith("hex(") and head.endswith(")"):
            vtype = int(head[4:-1], 16)
        else:
            raise RegParseError(f"bad hex type: {head!r}")
        raw = _hex_bytes(body)
        if vtype in (REG_SZ, REG_EXPAND_SZ):
            return vtype, _decode_string_bytes(raw, unicode).rstrip("\x00")
        if vtype == REG_MULTI_SZ:
            text = _decode_string_bytes(raw, unicode)
            return vtype, tuple(p for p in text.split("\x00") if p)
        if vtype == REG_QWORD:
            return vtype, int.from_bytes(raw[:8].ljust(8, b"\x00"), "little")
        if vtype == REG_DWORD:
            return vtype, int.from_bytes(raw[:4].ljust(4, b"\x00"), "little")
        if vtype == REG_DWORD_BIG_ENDIAN:
            return vtype, int.from_bytes(raw[:4].rjust(4, b"\x00"), "big")
        return vtype, raw
    raise RegParseError(f"unknown value data: {data[:40]!r}")


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations, which regedit only emits inside hex data."""
    out: list[tuple[int, str]] = []
    pending: str | None = None
    start = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if pending is not None:
            pending += line.strip()
        else:
            pending, start = line, lineno
        if pending.endswith("\\"):
            split = None
            try:
                split = _split_value_line(pending)
            except RegParseError:
                split = None
            if split and split[1].lower().startswith("hex"):
                pending = pending[:-1]
                continue
        out.append((start, pending))
        pending = None
    if pending is not None:
        out.append((start, pending))
    return out


def parse_reg(data: bytes, label: str) -> ParsedSource:
    text, encoding = decode_text(data)
    src = ParsedSource(label=label, kind="reg", families={"reg"}, encoding=encoding)
    lines = logical_lines(text)
    body = [(n, ln) for n, ln in lines if ln.strip()]
    if not body:
        raise RegParseError("empty .reg file")
    header = body[0][1].strip()
    if header == V5_HEADER:
        unicode = True
    elif header == V4_HEADER:
        unicode = False
    else:
        raise RegParseError(f"missing .reg header, found {header[:40]!r}")
    key: str | None = None
    for lineno, line in body[1:]:
        stripped = line.strip()
        if stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            inner = stripped[1:-1].strip()
            if inner.startswith("-"):
                src.ops.append(DeleteKeyOp(norm_reg_key(inner[1:])))
                key = None
            else:
                key = norm_reg_key(inner)
            continue
        if key is None:
            src.warnings.append(f"line {lineno}: value outside a key (or under a deleted key)")
            continue
        try:
            split = _split_value_line(stripped)
            if split is None:
                src.warnings.append(f"line {lineno}: unrecognized line")
                continue
            name, data_text = split
            decoded = decode_value(data_text, unicode)
        except (RegParseError, ValueError) as exc:
            src.warnings.append(f"line {lineno}: {exc}")
            continue
        path = f"reg:{key}!{name}"
        if decoded is None:
            src.ops.append(DeleteValueOp(path))
        else:
            vtype, value = decoded
            src.ops.append(SetOp(path, value, REG_TYPE_NAMES.get(vtype, f"type{vtype}"), data_text[:200]))
    return src


# ---------------------------------------------------------------- writer

TYPE_BY_NAME = {v: k for k, v in REG_TYPE_NAMES.items()}


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _hex_lines(prefix: str, raw: bytes, width: int = 76) -> str:
    """Format hex data the way regedit wraps it: comma list, trailing backslash, 2-space indent."""
    items = [f"{b:02x}" for b in raw]
    out_lines: list[str] = []
    line = prefix
    for i, item in enumerate(items):
        piece = item + ("," if i < len(items) - 1 else "")
        if len(line) + len(piece) > width and line.strip():
            out_lines.append(line + "\\")
            line = "  "
        line += piece
    out_lines.append(line)
    return "\r\n".join(out_lines)


def format_value(name: str, vtype: int, value: object, unicode: bool = True) -> str:
    lhs = "@" if name == "" else f'"{_escape(name)}"'
    enc = "utf-16-le" if unicode else "cp1252"
    if vtype == REG_SZ:
        return f'{lhs}="{_escape(str(value))}"'
    if vtype == REG_DWORD:
        return f"{lhs}=dword:{int(value):08x}"  # type: ignore[arg-type]
    if vtype == REG_QWORD:
        return _hex_lines(f"{lhs}=hex(b):", int(value).to_bytes(8, "little"))  # type: ignore[arg-type]
    if vtype == REG_EXPAND_SZ:
        return _hex_lines(f"{lhs}=hex(2):", (str(value) + "\x00").encode(enc))
    if vtype == REG_MULTI_SZ:
        joined = "".join(f"{s}\x00" for s in value) + "\x00"  # type: ignore[union-attr]
        return _hex_lines(f"{lhs}=hex(7):", joined.encode(enc))
    if vtype == REG_BINARY:
        return _hex_lines(f"{lhs}=hex:", bytes(value))  # type: ignore[arg-type]
    if vtype == REG_NONE:
        return _hex_lines(f"{lhs}=hex(0):", bytes(value or b""))  # type: ignore[arg-type]
    return _hex_lines(f"{lhs}=hex({vtype:x}):", bytes(value))  # type: ignore[arg-type]


def render_reg(
    keys: list[tuple[str, list[tuple[str, int | None, object]]]],
    version: int = 5,
    delete_keys: list[str] | None = None,
    comments: list[str] | None = None,
) -> str:
    """keys: [(key, [(value name, type or None for delete, value)])]."""
    unicode = version == 5
    lines = [V5_HEADER if unicode else V4_HEADER, ""]
    for comment in comments or []:
        lines.append(f"; {comment}")
    if comments:
        lines.append("")
    for key in delete_keys or []:
        lines += [f"[-{key}]", ""]
    for key, values in keys:
        lines.append(f"[{key}]")
        for name, vtype, value in values:
            if vtype is None:
                lhs = "@" if name == "" else f'"{_escape(name)}"'
                lines.append(f"{lhs}=-")
            else:
                lines.append(format_value(name, vtype, value, unicode))
        lines.append("")
    return "\r\n".join(lines) + "\r\n"


def encode_reg(text: str, version: int = 5) -> bytes:
    if version == 5:
        return b"\xff\xfe" + text.encode("utf-16-le")
    return text.encode("cp1252")
