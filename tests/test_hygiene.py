"""Repository hygiene: offline-only code, no em dashes, no local paths, synthetic identities only."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".py", ".toml", ".md", ".yml", ".yaml", ".txt", ".cfg", ".html", ".json", ".gitignore", ""}
EM_DASH = chr(0x2014)


def _text_files():
    skip = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist", "out"}
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & skip) and (p.suffix in TEXT_SUFFIXES or p.name == "LICENSE"):
            if p.name.endswith(".egg-info") or any(part.endswith(".egg-info") for part in p.parts):
                continue
            yield p


def test_no_em_dash_anywhere():
    bad = [p.relative_to(ROOT).as_posix() for p in _text_files() if EM_DASH in p.read_text(encoding="utf-8", errors="ignore")]
    assert not bad, bad


def test_no_local_user_paths():
    pattern = re.compile(r"[A-Za-z]:\\+Users\\+|/home/[a-z]|/Users/[A-Za-z]")
    bad = [p.relative_to(ROOT).as_posix() for p in _text_files() if pattern.search(p.read_text(encoding="utf-8", errors="ignore"))]
    assert not bad, bad


def test_only_synthetic_domain_sids():
    sid = re.compile(r"S-1-5-21-(\d+)-(\d+)-(\d+)")
    allowed = {("1111111111", "2222222222", "3333333333")}
    for p in _text_files():
        for m in sid.finditer(p.read_text(encoding="utf-8", errors="ignore")):
            assert m.groups() in allowed, (p.name, m.group(0))


def test_source_never_touches_the_live_system():
    banned = re.compile(r"^\s*(import|from)\s+(winreg|_winreg|ctypes|subprocess)\b|os\.system\(|secedit\.exe|auditpol\.exe", re.M)
    for p in (ROOT / "src").rglob("*.py"):
        assert not banned.search(p.read_text(encoding="utf-8")), p.name
