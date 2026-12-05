"""Baselines as data (TOML or JSON).

A baseline has a [baseline] table (name, version, description) and a list of
[[control]] tables. Each control:

  id          unique id, e.g. "WB-UAC-01"
  area        grouping for scores, e.g. "User Account Control"
  title       short human title
  setting     setting path: reg:HKLM\\...\\Key!Value, secedit:<Section>!<Name>,
              right:<SeConstant>, audit:<Subcategory name>
  op          equals | at_least | at_most | between | one_of | bits_all |
              contains_sids | only_sids | excludes_sids
  expected    value for the op (number, string, list, or [low, high] for between)
  severity    high | medium | low
  rationale   why the setting matters, in your own words
  reference   documentation URL (optional, but recommended)
  value_type  optional registry type for remediation drafts (REG_DWORD default)
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from win_baseline.sids import normalize_principal
from win_baseline.util import family_of, setting_id

OPS = (
    "equals",
    "at_least",
    "at_most",
    "between",
    "one_of",
    "bits_all",
    "contains_sids",
    "only_sids",
    "excludes_sids",
)
SID_OPS = ("contains_sids", "only_sids", "excludes_sids")
SEVERITIES = ("high", "medium", "low")
SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}


class BaselineError(ValueError):
    pass


@dataclass
class Control:
    id: str
    area: str
    title: str
    setting: str
    op: str
    expected: Any
    severity: str = "medium"
    rationale: str = ""
    reference: str = ""
    value_type: str = "REG_DWORD"
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def family(self) -> str:
        return family_of(self.setting)

    @property
    def key(self) -> str:
        return setting_id(self.setting)


@dataclass
class Baseline:
    name: str
    version: str
    description: str
    controls: list[Control]
    label: str = ""

    def by_id(self) -> dict[str, Control]:
        return {c.id: c for c in self.controls}


def _normalize_expected(op: str, expected: Any, cid: str) -> Any:
    if op in SID_OPS:
        if not isinstance(expected, list):
            raise BaselineError(f"{cid}: {op} needs a list of SIDs or names")
        return frozenset(normalize_principal(str(x)) for x in expected)
    if op == "between":
        if not (isinstance(expected, list) and len(expected) == 2):
            raise BaselineError(f"{cid}: between needs [low, high]")
        return (expected[0], expected[1])
    if op == "one_of":
        if not isinstance(expected, list) or not expected:
            raise BaselineError(f"{cid}: one_of needs a non-empty list")
        return tuple(expected)
    if op in ("at_least", "at_most", "bits_all") and not isinstance(expected, int):
        raise BaselineError(f"{cid}: {op} needs an integer")
    return expected


def parse_baseline(doc: dict[str, Any], label: str = "") -> Baseline:
    meta = doc.get("baseline", {})
    raw_controls = doc.get("control") or doc.get("controls") or []
    if not raw_controls:
        raise BaselineError("baseline has no controls")
    controls: list[Control] = []
    seen: set[str] = set()
    known = {"id", "area", "title", "setting", "op", "expected", "severity", "rationale", "reference", "value_type"}
    for raw in raw_controls:
        missing = [k for k in ("id", "title", "setting", "op", "expected") if k not in raw]
        if missing:
            raise BaselineError(f"control {raw.get('id', '?')}: missing {', '.join(missing)}")
        cid = str(raw["id"])
        if cid in seen:
            raise BaselineError(f"duplicate control id {cid}")
        seen.add(cid)
        op = raw["op"]
        if op not in OPS:
            raise BaselineError(f"{cid}: unknown op {op!r}")
        severity = raw.get("severity", "medium")
        if severity not in SEVERITIES:
            raise BaselineError(f"{cid}: unknown severity {severity!r}")
        if family_of(raw["setting"]) not in ("reg", "secedit", "right", "audit", "auditopt"):
            raise BaselineError(f"{cid}: unknown setting family in {raw['setting']!r}")
        if (op in SID_OPS) != (family_of(raw["setting"]) == "right"):
            raise BaselineError(f"{cid}: SID ops go with right: settings and only there")
        controls.append(
            Control(
                id=cid,
                area=raw.get("area", "General"),
                title=raw["title"],
                setting=raw["setting"],
                op=op,
                expected=_normalize_expected(op, raw["expected"], cid),
                severity=severity,
                rationale=raw.get("rationale", ""),
                reference=raw.get("reference", ""),
                value_type=raw.get("value_type", "REG_DWORD"),
                extra={k: v for k, v in raw.items() if k not in known},
            )
        )
    return Baseline(
        name=str(meta.get("name", label or "baseline")),
        version=str(meta.get("version", "")),
        description=str(meta.get("description", "")),
        controls=controls,
        label=label,
    )


def load_baseline(path: Path | None = None) -> Baseline:
    """Load a TOML or JSON baseline; None loads the bundled illustrative example."""
    if path is None:
        text = resources.files("win_baseline").joinpath("data/example_baseline.toml").read_text(encoding="utf-8")
        return parse_baseline(tomllib.loads(text), "example_baseline.toml")
    text = path.read_text(encoding="utf-8-sig")
    try:
        doc = json.loads(text) if path.suffix.lower() == ".json" else tomllib.loads(text)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        raise BaselineError(f"{path.name}: {exc}") from exc
    return parse_baseline(doc, path.name)


def expected_display(control: Control) -> str:
    exp = control.expected
    if control.op in SID_OPS:
        from win_baseline.sids import principal_label

        listed = ", ".join(principal_label(p) for p in sorted(exp)) or "(nobody)"
        return {"contains_sids": "includes ", "only_sids": "only ", "excludes_sids": "none of "}[control.op] + listed
    if control.op == "between":
        return f"between {exp[0]} and {exp[1]}"
    if control.op == "one_of":
        return "one of " + ", ".join(str(x) for x in exp)
    if control.op == "at_least":
        return f">= {exp}"
    if control.op == "at_most":
        return f"<= {exp}"
    if control.op == "bits_all":
        from win_baseline.parsers.auditcsv import INCLUSION_TEXT

        return f"includes {INCLUSION_TEXT.get(exp, exp)}"
    return f"= {exp}"
