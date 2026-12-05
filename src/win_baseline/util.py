"""Shared helpers: text decoding, path display safety, setting-path normalization."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath, PureWindowsPath

HIVE_ALIASES = {
    "hkey_local_machine": "HKLM",
    "hklm": "HKLM",
    "machine": "HKLM",
    "hkey_current_user": "HKCU",
    "hkcu": "HKCU",
    "user": "HKCU",
    "hkey_users": "HKU",
    "hku": "HKU",
    "hkey_classes_root": "HKCR",
    "hkcr": "HKCR",
    "hkey_current_config": "HKCC",
    "hkcc": "HKCC",
}


def decode_text(data: bytes) -> tuple[str, str]:
    """Decode exported text, honoring a BOM. Returns (text, encoding name).

    secedit and regedit (version 5 files) write UTF-16 LE with a BOM; REGEDIT4
    files and auditpol backups are usually single-byte or UTF-8.
    """
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le"), "utf-16-le-bom"
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be"), "utf-16-be-bom"
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8"), "utf-8-bom"
    if len(data) >= 4 and data[1] == 0 and data[3] == 0 and data[0] != 0:
        return data.decode("utf-16-le"), "utf-16-le"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace"), "cp1252"


def is_absolute_any(text: str) -> bool:
    """True when a path string is absolute under Windows or POSIX rules."""
    win = PureWindowsPath(text)
    return bool(win.drive) or win.is_absolute() or PurePosixPath(text).is_absolute() or text.startswith("\\")


def display_path(path: Path, base: Path | None = None) -> str:
    """A path safe to print in reports: relative to base (or cwd), else the bare file name."""
    resolved = path.resolve()
    for anchor in (base, Path.cwd()):
        if anchor is None:
            continue
        try:
            rel = resolved.relative_to(anchor.resolve())
        except ValueError:
            continue
        text = rel.as_posix()
        return text or path.name
    return path.name


def safe_join(base: Path, relative: str) -> Path:
    """Join a manifest-relative path, refusing absolute paths and escapes."""
    if is_absolute_any(relative):
        raise ValueError(f"manifest path must be relative: {relative!r}")
    parts = PureWindowsPath(relative).parts if "\\" in relative else PurePosixPath(relative).parts
    if ".." in parts:
        raise ValueError(f"manifest path must not contain '..': {relative!r}")
    target = base.joinpath(*parts)
    root = os.path.normcase(str(base.resolve()))
    if not os.path.normcase(str(target.resolve())).startswith(root):
        raise ValueError(f"manifest path escapes the snapshot: {relative!r}")
    return target


def norm_reg_key(key: str) -> str:
    """Canonical registry key text: hive alias, single backslashes, no trailing slash."""
    parts = [p for p in key.replace("/", "\\").split("\\") if p]
    if not parts:
        return ""
    hive = HIVE_ALIASES.get(parts[0].lower(), parts[0].upper())
    return "\\".join([hive, *parts[1:]])


def reg_path(key: str, value: str) -> str:
    return f"reg:{norm_reg_key(key)}!{value}"


def setting_id(path: str) -> str:
    """Case-insensitive identity of a setting path, used for matching and merging."""
    family, _, rest = path.partition(":")
    family = family.strip().lower()
    if family == "reg":
        key, _, value = rest.rpartition("!")
        return f"reg:{norm_reg_key(key).lower()}!{value.strip().lower()}"
    return f"{family}:{' '.join(rest.split()).lower()}"


def family_of(path: str) -> str:
    return path.partition(":")[0].strip().lower()
