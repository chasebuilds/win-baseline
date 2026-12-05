"""Small builders for tests. Everything is written under pytest's tmp_path."""

from __future__ import annotations

import json
from pathlib import Path

from win_baseline.parsers.auditcsv import render_audit_csv
from win_baseline.parsers.inf import encode_utf16_bom, render_inf
from win_baseline.parsers.pol import build_pol
from win_baseline.parsers.regfile import encode_reg, render_reg

LSA = "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Lsa"


def write_inf(path: Path, **kwargs) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_utf16_bom(render_inf(**kwargs)))
    return path


def write_reg(path: Path, keys, version: int = 5, delete_keys=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_reg(render_reg(keys, version=version, delete_keys=delete_keys), version))
    return path


def write_pol(path: Path, entries) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_pol(entries))
    return path


def write_audit(path: Path, rows) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_audit_csv(rows), encoding="utf-8", newline="")
    return path


def write_manifest(folder: Path, sources, name: str = "TEST-MACHINE") -> Path:
    (folder / "sources.json").write_text(json.dumps({"name": name, "sources": sources}), encoding="utf-8")
    return folder
