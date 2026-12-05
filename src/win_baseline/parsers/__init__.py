"""Format detection and loading of exported files and GPO backup folders."""

from __future__ import annotations

from pathlib import Path

from win_baseline.model import ParsedSource
from win_baseline.parsers.auditcsv import parse_audit_csv
from win_baseline.parsers.inf import parse_inf
from win_baseline.parsers.pol import SIGNATURE, parse_pol
from win_baseline.parsers.regfile import parse_reg
from win_baseline.util import decode_text, display_path

__all__ = ["detect_kind", "load_path", "SourceError"]


class SourceError(ValueError):
    pass


def detect_kind(path: Path, data: bytes) -> str:
    if data[:4] == SIGNATURE.to_bytes(4, "little"):
        return "registry-pol"
    head = decode_text(data[:4096])[0].lstrip("﻿").lstrip()
    if head.startswith("Windows Registry Editor Version") or head.startswith("REGEDIT4"):
        return "reg"
    first = head.splitlines()[0] if head else ""
    if first.startswith("Machine Name,") or "Subcategory GUID" in first:
        return "auditpol-csv"
    content = next((ln.strip() for ln in head.splitlines() if ln.strip() and not ln.strip().startswith(";")), "")
    if content.startswith("["):
        return "gpttmpl-inf" if path.name.lower() == "gpttmpl.inf" else "secedit-inf"
    raise SourceError(f"{path.name}: unrecognized format")


def _hive_for(path: Path) -> str:
    parts = [p.lower() for p in path.parts]
    if "user" in parts and "machine" not in parts:
        return "HKCU"
    return "HKLM"


def load_file(path: Path, base: Path | None = None) -> ParsedSource:
    data = path.read_bytes()
    label = display_path(path, base)
    kind = detect_kind(path, data)
    if kind == "registry-pol":
        return parse_pol(data, label, hive=_hive_for(path))
    if kind == "reg":
        return parse_reg(data, label)
    if kind == "auditpol-csv":
        return parse_audit_csv(data, label)
    return parse_inf(data, label, kind=kind)


def load_gpo_backup(folder: Path, base: Path | None = None) -> list[ParsedSource]:
    """Find Registry.pol, GptTmpl.inf and audit.csv anywhere under a GPO backup folder."""
    wanted = {"registry.pol", "gpttmpl.inf", "audit.csv"}
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p.name.lower() in wanted)
    if not files:
        raise SourceError(f"{folder.name}: no Registry.pol, GptTmpl.inf or audit.csv found")
    out = []
    for f in files:
        src = load_file(f, base)
        if src.kind == "auditpol-csv":
            src.kind = "gpo-audit-csv"
        elif src.kind == "registry-pol":
            src.kind = "gpo-registry-pol"
        out.append(src)
    return out


def load_path(path: Path, base: Path | None = None) -> list[ParsedSource]:
    if path.is_dir():
        return load_gpo_backup(path, base)
    return [load_file(path, base)]
