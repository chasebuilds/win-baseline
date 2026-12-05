"""Compare a merged snapshot against a baseline.

Status per control:
  pass     the effective value meets the expectation
  fail     the effective value does not meet it
  missing  a source of the right kind was provided, but the setting is absent
           (or a higher layer deleted it)
  unknown  no source of that kind was provided, or the value could not be read
           as the type the comparison needs

User rights are a special case: secedit omits a right that nobody holds, so an
absent right in a provided INF counts as an empty set rather than missing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from win_baseline.baseline import SEVERITY_WEIGHT, SID_OPS, Baseline, Control, expected_display
from win_baseline.model import EffectiveSetting, ProvenanceEntry, Snapshot
from win_baseline.parsers.auditcsv import INCLUSION_TEXT
from win_baseline.sids import principal_label

STATUSES = ("pass", "fail", "missing", "unknown")


@dataclass
class Result:
    control: Control
    status: str
    current: Any = None
    current_display: str = ""
    expected_display: str = ""
    explanation: str = ""
    source: str = ""
    layer: str = ""
    history: list[ProvenanceEntry] = field(default_factory=list)
    conflict: bool = False


@dataclass
class AreaScore:
    area: str
    counts: dict[str, int]
    score: int | None  # 0..100 severity-weighted pass rate over assessed controls


@dataclass
class Report:
    snapshot: Snapshot
    baseline: Baseline
    results: list[Result]
    areas: list[AreaScore]
    overall: int | None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def _equal(current: Any, expected: Any) -> bool | None:
    if isinstance(expected, int) and not isinstance(expected, bool):
        num = _as_int(current)
        return None if num is None else num == expected
    if isinstance(expected, list):
        if not isinstance(current, (tuple, list)):
            return None
        return [str(x) for x in current] == [str(x) for x in expected]
    if isinstance(expected, str):
        if isinstance(current, (tuple, list)):
            return None
        return str(current).strip().lower() == expected.strip().lower()
    return current == expected


def compare(control: Control, current: Any) -> bool | None:
    """True/False for pass/fail, None when the value cannot be compared."""
    op, exp = control.op, control.expected
    if op == "equals":
        return _equal(current, exp)
    if op == "one_of":
        outcomes = [_equal(current, e) for e in exp]
        if all(o is None for o in outcomes):
            return None
        return any(outcomes)
    if op in SID_OPS:
        if not isinstance(current, frozenset):
            return None
        if op == "contains_sids":
            return exp <= current
        if op == "only_sids":
            return current <= exp
        return not (current & exp)
    num = _as_int(current)
    if num is None:
        return None
    if op == "at_least":
        return num >= exp
    if op == "at_most":
        return num <= exp
    if op == "between":
        return exp[0] <= num <= exp[1]
    if op == "bits_all":
        return (num & exp) == exp
    return None


def display_value(control: Control, value: Any) -> str:
    if value is None:
        return "(absent)"
    if isinstance(value, frozenset):
        return ", ".join(principal_label(p) for p in sorted(value)) or "(nobody)"
    if control.family == "audit" and isinstance(value, int):
        return INCLUSION_TEXT.get(value, str(value))
    if isinstance(value, (tuple, list)):
        return " | ".join(str(v) for v in value)
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _explain(control: Control, status: str, cur: str, exp: str, setting: EffectiveSetting | None) -> str:
    if status == "pass":
        text = f"Effective value {cur} meets the expectation ({exp})."
    elif status == "fail":
        text = f"Effective value {cur} does not meet the expectation ({exp})."
    elif status == "missing":
        text = (
            "The setting is not present in the provided sources, so Windows falls back to its default,"
            " which this baseline does not rely on."
        )
    else:
        text = "No source of this kind was provided, or the value could not be read for this comparison."
    if setting is not None and setting.conflict:
        sets = [h for h in setting.history if h.action == "set"]
        if len(sets) > 1:
            text += f" Sources disagree; {setting.source} ({setting.layer}) wins by precedence."
    return text


def evaluate_control(control: Control, snap: Snapshot) -> Result:
    exp = expected_display(control)
    setting = snap.settings.get(control.key)
    family_present = control.family in snap.families
    if setting is None:
        removed = snap.deleted.get(control.key, [])
        if control.family == "right" and family_present:
            current: Any = frozenset()
            ok = compare(control, current)
            status = "pass" if ok else "fail"
            cur = "(nobody, right not listed in export)"
            return Result(control, status, current, cur, exp, _explain(control, status, cur, exp, None), history=removed)
        status = "missing" if family_present else "unknown"
        explanation = _explain(control, status, "", exp, None)
        if removed:
            explanation = f"Deleted by {removed[-1].source} ({removed[-1].layer}). " + explanation
        return Result(control, status, None, "(absent)", exp, explanation, history=removed)
    ok = compare(control, setting.value)
    cur = display_value(control, setting.value)
    status = "unknown" if ok is None else ("pass" if ok else "fail")
    return Result(
        control,
        status,
        setting.value,
        cur,
        exp,
        _explain(control, status, cur, exp, setting),
        setting.source,
        setting.layer,
        list(setting.history),
        setting.conflict,
    )


def score(results: list[Result]) -> int | None:
    assessed = [r for r in results if r.status != "unknown"]
    total = sum(SEVERITY_WEIGHT[r.control.severity] for r in assessed)
    if not total:
        return None
    good = sum(SEVERITY_WEIGHT[r.control.severity] for r in assessed if r.status == "pass")
    return round(100 * good / total)


def evaluate(snap: Snapshot, baseline: Baseline) -> Report:
    results = [evaluate_control(c, snap) for c in baseline.controls]
    areas: list[AreaScore] = []
    for area in dict.fromkeys(r.control.area for r in results):
        subset = [r for r in results if r.control.area == area]
        counts = {s: sum(1 for r in subset if r.status == s) for s in STATUSES}
        areas.append(AreaScore(area, counts, score(subset)))
    return Report(snap, baseline, results, areas, score(results))
