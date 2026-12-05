"""Drift between two snapshots, and stricter/looser changes between two baselines."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from win_baseline.baseline import Baseline, Control, expected_display
from win_baseline.evaluate import Report, evaluate
from win_baseline.model import Snapshot


def _plain(value: Any) -> Any:
    if isinstance(value, frozenset):
        return sorted(value)
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, bytes):
        return value.hex()
    return value


@dataclass
class SettingChange:
    path: str
    change: str  # added | removed | changed
    before: Any = None
    after: Any = None
    before_source: str = ""
    after_source: str = ""


@dataclass
class StatusChange:
    control_id: str
    title: str
    before: str
    after: str
    direction: str  # regressed | improved | changed


@dataclass
class Drift:
    before: str
    after: str
    settings: list[SettingChange]
    controls: list[StatusChange] = field(default_factory=list)


_RANK = {"pass": 0, "unknown": 1, "missing": 2, "fail": 3}


def snapshot_drift(a: Snapshot, b: Snapshot, baseline: Baseline | None = None) -> Drift:
    changes: list[SettingChange] = []
    for sid in sorted(set(a.settings) | set(b.settings)):
        x, y = a.settings.get(sid), b.settings.get(sid)
        if x is None and y is not None:
            changes.append(SettingChange(y.path, "added", None, _plain(y.value), "", y.source))
        elif y is None and x is not None:
            changes.append(SettingChange(x.path, "removed", _plain(x.value), None, x.source, ""))
        elif x is not None and y is not None and _plain(x.value) != _plain(y.value):
            changes.append(SettingChange(y.path, "changed", _plain(x.value), _plain(y.value), x.source, y.source))
    drift = Drift(a.name, b.name, changes)
    if baseline is not None:
        ra, rb = evaluate(a, baseline), evaluate(b, baseline)
        drift.controls = status_changes(ra, rb)
    return drift


def status_changes(ra: Report, rb: Report) -> list[StatusChange]:
    out = []
    for x, y in zip(ra.results, rb.results, strict=True):
        if x.status != y.status:
            if _RANK[y.status] > _RANK[x.status]:
                direction = "regressed"
            elif _RANK[y.status] < _RANK[x.status]:
                direction = "improved"
            else:
                direction = "changed"
            out.append(StatusChange(x.control.id, x.control.title, x.status, y.status, direction))
    return out


# ---------------------------------------------------------------- baselines


@dataclass
class ControlDelta:
    control_id: str
    title: str
    change: str  # added | removed | stricter | looser | changed | severity | same
    before: str = ""
    after: str = ""
    note: str = ""


def _direction(old: Control, new: Control) -> str:
    """stricter | looser | changed | same for the expectation alone."""
    if old.op != new.op:
        return "changed"
    a, b = old.expected, new.expected
    if a == b:
        return "same"
    op = old.op
    try:
        if op == "at_least":
            return "stricter" if b > a else "looser"
        if op == "at_most":
            return "stricter" if b < a else "looser"
        if op == "between":
            if b[0] >= a[0] and b[1] <= a[1]:
                return "stricter"
            if b[0] <= a[0] and b[1] >= a[1]:
                return "looser"
            return "changed"
        if op == "one_of":
            sa, sb = set(a), set(b)
            return "stricter" if sb < sa else "looser" if sb > sa else "changed"
        if op == "bits_all":
            return "stricter" if (b & a) == a else "looser" if (a & b) == b else "changed"
        if op in ("contains_sids", "excludes_sids"):
            return "stricter" if b > a else "looser" if b < a else "changed"
        if op == "only_sids":
            return "stricter" if b < a else "looser" if b > a else "changed"
    except TypeError:
        return "changed"
    return "changed"


def baseline_diff(old: Baseline, new: Baseline) -> list[ControlDelta]:
    """Match controls by setting path (ids may be renumbered between versions)."""
    out: list[ControlDelta] = []
    old_by = {c.key: c for c in old.controls}
    new_by = {c.key: c for c in new.controls}
    for key, c in new_by.items():
        if key not in old_by:
            out.append(ControlDelta(c.id, c.title, "added", "", expected_display(c), "new requirement: stricter"))
    for key, c in old_by.items():
        if key not in new_by:
            out.append(ControlDelta(c.id, c.title, "removed", expected_display(c), "", "requirement dropped: looser"))
    for key, o in old_by.items():
        n = new_by.get(key)
        if n is None:
            continue
        direction = _direction(o, n)
        note = ""
        if o.severity != n.severity:
            note = f"severity {o.severity} -> {n.severity}"
            if direction == "same":
                direction = "severity"
        out.append(ControlDelta(n.id, n.title, direction, expected_display(o), expected_display(n), note))
    order = {"stricter": 0, "looser": 1, "changed": 2, "added": 3, "removed": 4, "severity": 5, "same": 6}
    return sorted(out, key=lambda d: (order[d.change], d.control_id))
