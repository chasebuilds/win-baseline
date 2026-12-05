"""Registry.pol (PReg) files, as described in Microsoft's "Registry Policy File Format".

Header: DWORD signature 0x67655250 ("PReg" in little-endian bytes) and DWORD version 1.
Body: entries [key;value;type;size;data] where the brackets and semicolons are
UTF-16 LE characters, key and value are NUL-terminated UTF-16 LE strings, type and
size are little-endian DWORDs and data is `size` raw bytes. Keys carry no hive:
the file's location (Machine or User folder) decides HKLM or HKCU.

Special value names: **del.<name>, **delvals., **DeleteValues (semicolon list),
**DeleteKeys (semicolon list), **SecureKey (permission flag, ignored here).
"""

from __future__ import annotations

import struct

from win_baseline.model import (
    REG_BINARY,
    REG_DWORD,
    REG_DWORD_BIG_ENDIAN,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_QWORD,
    REG_SZ,
    REG_TYPE_NAMES,
    DeleteKeyOp,
    DeleteValueOp,
    ParsedSource,
    SetOp,
)
from win_baseline.util import norm_reg_key

SIGNATURE = 0x67655250
VERSION = 1
_OPEN, _SEMI, _CLOSE = "[".encode("utf-16-le"), ";".encode("utf-16-le"), "]".encode("utf-16-le")


class PolParseError(ValueError):
    pass


def _read_wstr(data: bytes, pos: int) -> tuple[str, int]:
    end = pos
    while end + 1 < len(data):
        if data[end] == 0 and data[end + 1] == 0:
            return data[pos:end].decode("utf-16-le"), end + 2
        end += 2
    raise PolParseError(f"unterminated string at offset {pos}")


def _expect(data: bytes, pos: int, token: bytes, what: str) -> int:
    if data[pos : pos + 2] != token:
        raise PolParseError(f"expected {what} at offset {pos}")
    return pos + 2


def decode_data(vtype: int, raw: bytes) -> object:
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    if vtype == REG_MULTI_SZ:
        return tuple(p for p in raw.decode("utf-16-le", errors="replace").split("\x00") if p)
    if vtype == REG_DWORD:
        return int.from_bytes(raw[:4].ljust(4, b"\x00"), "little")
    if vtype == REG_DWORD_BIG_ENDIAN:
        return int.from_bytes(raw[:4].rjust(4, b"\x00"), "big")
    if vtype == REG_QWORD:
        return int.from_bytes(raw[:8].ljust(8, b"\x00"), "little")
    return bytes(raw)


def iter_entries(data: bytes):
    """Yield (key, value_name, type, raw_data) tuples in file order."""
    if len(data) < 8:
        raise PolParseError("file too short for a PReg header")
    signature, version = struct.unpack_from("<II", data, 0)
    if signature != SIGNATURE:
        raise PolParseError(f"bad signature 0x{signature:08x}, expected 0x{SIGNATURE:08x}")
    if version != VERSION:
        raise PolParseError(f"unsupported PReg version {version}")
    pos = 8
    while pos < len(data):
        pos = _expect(data, pos, _OPEN, "'['")
        key, pos = _read_wstr(data, pos)
        pos = _expect(data, pos, _SEMI, "';' after key")
        value, pos = _read_wstr(data, pos)
        pos = _expect(data, pos, _SEMI, "';' after value")
        if pos + 4 > len(data):
            raise PolParseError("truncated type field")
        (vtype,) = struct.unpack_from("<I", data, pos)
        pos = _expect(data, pos + 4, _SEMI, "';' after type")
        if pos + 4 > len(data):
            raise PolParseError("truncated size field")
        (size,) = struct.unpack_from("<I", data, pos)
        pos = _expect(data, pos + 4, _SEMI, "';' after size")
        if pos + size > len(data):
            raise PolParseError(f"data of {size} bytes runs past end of file")
        raw = data[pos : pos + size]
        pos = _expect(data, pos + size, _CLOSE, "']'")
        yield key, value, vtype, raw


def parse_pol(data: bytes, label: str, hive: str = "HKLM", kind: str = "registry-pol") -> ParsedSource:
    src = ParsedSource(label=label, kind=kind, families={"reg"}, encoding="preg-utf-16-le")
    for key, value, vtype, raw in iter_entries(data):
        full_key = norm_reg_key(f"{hive}\\{key}")
        lower = value.lower()
        if lower.startswith("**del."):
            src.ops.append(DeleteValueOp(f"reg:{full_key}!{value[6:]}"))
        elif lower.startswith("**delvals"):
            src.ops.append(DeleteKeyOp(full_key, subkeys=False))
        elif lower.startswith("**deletevalues"):
            names = decode_data(REG_SZ, raw)
            for name in str(names).split(";"):
                if name.strip():
                    src.ops.append(DeleteValueOp(f"reg:{full_key}!{name.strip()}"))
        elif lower.startswith("**deletekeys"):
            names = decode_data(REG_SZ, raw)
            for sub in str(names).split(";"):
                if sub.strip():
                    src.ops.append(DeleteKeyOp(norm_reg_key(f"{full_key}\\{sub.strip()}")))
        elif lower.startswith("**securekey") or lower.startswith("**"):
            continue
        elif value == "" and vtype == 0 and not raw:
            continue  # key-only entry: creates the key, no value
        else:
            src.ops.append(SetOp(f"reg:{full_key}!{value}", decode_data(vtype, raw), REG_TYPE_NAMES.get(vtype, str(vtype))))
    return src


# ---------------------------------------------------------------- writer


def encode_data(vtype: int, value: object) -> bytes:
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return (str(value) + "\x00").encode("utf-16-le")
    if vtype == REG_MULTI_SZ:
        return ("".join(f"{s}\x00" for s in value) + "\x00").encode("utf-16-le")  # type: ignore[union-attr]
    if vtype == REG_DWORD:
        return int(value).to_bytes(4, "little")  # type: ignore[arg-type]
    if vtype == REG_QWORD:
        return int(value).to_bytes(8, "little")  # type: ignore[arg-type]
    if vtype == REG_BINARY:
        return bytes(value)  # type: ignore[arg-type]
    return bytes(value or b"")  # type: ignore[arg-type]


def build_pol(entries: list[tuple[str, str, int, object]]) -> bytes:
    """entries: [(key without hive, value name, type, python value)]."""
    out = bytearray(struct.pack("<II", SIGNATURE, VERSION))
    for key, value, vtype, data in entries:
        raw = encode_data(vtype, data)
        out += _OPEN + (key + "\x00").encode("utf-16-le") + _SEMI + (value + "\x00").encode("utf-16-le") + _SEMI
        out += struct.pack("<I", vtype) + _SEMI + struct.pack("<I", len(raw)) + _SEMI + raw + _CLOSE
    return bytes(out)
