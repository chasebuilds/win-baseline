"""Text, JSON, CSV and SARIF 2.1.0 renderings of a gap report, plus drift and baseline diffs."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from typing import Any

from win_baseline import __version__
from win_baseline.diff import ControlDelta, Drift
from win_baseline.evaluate import STATUSES, Report
from win_baseline.remediation import snippet

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def plain(value: Any) -> Any:
    if isinstance(value, frozenset):
        return sorted(value)
    if isinstance(value, tuple):
        return [plain(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def report_dict(report: Report) -> dict[str, Any]:
    snap, base = report.snapshot, report.baseline
    counts = {s: sum(1 for r in report.results if r.status == s) for s in STATUSES}
    return {
        "tool": {"name": "win-baseline", "version": __version__},
        "baseline": {"name": base.name, "version": base.version, "description": base.description, "file": base.label},
        "snapshot": {
            "name": snap.name,
            "families": sorted(snap.families),
            "sources": [
                {
                    "label": s.label,
                    "kind": s.kind,
                    "layer": s.layer,
                    "encoding": s.encoding,
                    "operations": len(s.ops),
                    "warnings": s.warnings,
                }
                for s in snap.sources
            ],
        },
        "summary": {"score": report.overall, "counts": counts, "controls": len(report.results)},
        "areas": [{"area": a.area, "score": a.score, "counts": a.counts} for a in report.areas],
        "results": [
            {
                "id": r.control.id,
                "area": r.control.area,
                "title": r.control.title,
                "severity": r.control.severity,
                "status": r.status,
                "setting": r.control.setting,
                "op": r.control.op,
                "expected": r.expected_display,
                "current": r.current_display,
                "current_raw": plain(r.current),
                "explanation": r.explanation,
                "effective_source": r.source,
                "effective_layer": r.layer,
                "conflict": r.conflict,
                "provenance": [{"source": h.source, "layer": h.layer, "action": h.action, "value": plain(h.value)} for h in r.history],
                "rationale": r.control.rationale,
                "reference": r.control.reference,
                "remediation_draft": snippet(r),
            }
            for r in report.results
        ],
    }


def to_json(report: Report) -> str:
    return json.dumps(report_dict(report), indent=2, ensure_ascii=False) + "\n"


def to_text(report: Report, verbose: bool = False) -> str:
    d = report_dict(report)
    lines = [
        f"win-baseline {__version__}  |  baseline: {d['baseline']['name']}  |  snapshot: {d['snapshot']['name']}",
        "Sources (low to high precedence):",
    ]
    for s in d["snapshot"]["sources"]:
        lines.append(f"  [{s['layer']}] {s['label']} ({s['kind']}, {s['operations']} entries)")
        lines += [f"      warning: {w}" for w in s["warnings"]]
    c = d["summary"]["counts"]
    score = d["summary"]["score"]
    lines.append(
        f"Score: {score if score is not None else 'n/a'}  "
        f"pass {c['pass']}  fail {c['fail']}  missing {c['missing']}  unknown {c['unknown']}"
    )
    for area in report.areas:
        lines.append("")
        sc = "n/a" if area.score is None else f"{area.score}"
        lines.append(f"== {area.area}  (score {sc})")
        for r in d["results"]:
            if r["area"] != area.area:
                continue
            mark = {"pass": "PASS", "fail": "FAIL", "missing": "MISS", "unknown": "UNKN"}[r["status"]]
            lines.append(f"  {mark} {r['id']} [{r['severity']}] {r['title']}")
            if r["status"] != "pass" or verbose:
                lines.append(f"       current: {r['current']}  expected: {r['expected']}")
                lines.append(f"       {r['explanation']}")
                if r["effective_source"]:
                    lines.append(f"       from: {r['effective_source']} ({r['effective_layer']})")
            if verbose and len(r["provenance"]) > 1:
                for h in r["provenance"]:
                    lines.append(f"         {h['action']:7} {h['source']} ({h['layer']}): {h['value']}")
    lines.append("")
    lines.append("Remediation snippets are DRAFTS to review. win-baseline never applies changes.")
    return "\n".join(lines) + "\n"


def to_csv(report: Report) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(
        [
            "id",
            "area",
            "severity",
            "status",
            "title",
            "setting",
            "expected",
            "current",
            "source",
            "layer",
            "conflict",
            "reference",
        ]
    )
    for r in report_dict(report)["results"]:
        w.writerow(
            [
                r["id"],
                r["area"],
                r["severity"],
                r["status"],
                r["title"],
                r["setting"],
                r["expected"],
                r["current"],
                r["effective_source"],
                r["effective_layer"],
                "yes" if r["conflict"] else "",
                r["reference"],
            ]
        )
    return buf.getvalue()


def to_sarif(report: Report) -> str:
    d = report_dict(report)
    rules = []
    index = {}
    for i, r in enumerate(d["results"]):
        index[r["id"]] = i
        rule: dict[str, Any] = {
            "id": r["id"],
            "name": r["id"].replace("-", ""),
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["rationale"] or r["title"]},
            "defaultConfiguration": {"level": SARIF_LEVEL[r["severity"]]},
            "properties": {"area": r["area"], "severity": r["severity"], "setting": r["setting"]},
        }
        if r["reference"]:
            rule["helpUri"] = r["reference"]
        rules.append(rule)
    results = []
    for r in d["results"]:
        if r["status"] == "pass":
            kind, level = "pass", "none"
        elif r["status"] == "unknown":
            kind, level = "review", "none"
        else:
            kind, level = "fail", SARIF_LEVEL[r["severity"]]
        res: dict[str, Any] = {
            "ruleId": r["id"],
            "ruleIndex": index[r["id"]],
            "kind": kind,
            "level": level,
            "message": {"text": f"{r['title']}: {r['status']}. Current {r['current']}, expected {r['expected']}. {r['explanation']}"},
            "locations": [
                {
                    "logicalLocations": [{"fullyQualifiedName": r["setting"], "kind": "setting"}],
                    **({"physicalLocation": {"artifactLocation": {"uri": r["effective_source"]}}} if r["effective_source"] else {}),
                }
            ],
            "properties": {"status": r["status"], "area": r["area"], "conflict": r["conflict"]},
        }
        results.append(res)
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "win-baseline", "version": __version__, "rules": rules}},
                "results": results,
                "properties": {
                    "baseline": d["baseline"]["name"],
                    "snapshot": d["snapshot"]["name"],
                    "score": d["summary"]["score"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- drift and baseline diff


def drift_dict(drift: Drift) -> dict[str, Any]:
    return {
        "before": drift.before,
        "after": drift.after,
        "settings": [asdict(c) for c in drift.settings],
        "controls": [asdict(c) for c in drift.controls],
    }


def drift_text(drift: Drift) -> str:
    lines = [f"Drift: {drift.before} -> {drift.after}", f"{len(drift.settings)} setting change(s)"]
    for c in drift.settings:
        if c.change == "changed":
            lines.append(f"  ~ {c.path}: {c.before} -> {c.after}  ({c.before_source} -> {c.after_source})")
        elif c.change == "added":
            lines.append(f"  + {c.path} = {c.after}  ({c.after_source})")
        else:
            lines.append(f"  - {c.path} (was {c.before}, {c.before_source})")
    if drift.controls:
        lines.append(f"{len(drift.controls)} control status change(s)")
        for s in drift.controls:
            lines.append(f"  {s.direction:9} {s.control_id} {s.before} -> {s.after}  {s.title}")
    return "\n".join(lines) + "\n"


def baseline_diff_text(deltas: list[ControlDelta], old: str, new: str) -> str:
    lines = [f"Baseline diff: {old} -> {new}"]
    counts: dict[str, int] = {}
    for d in deltas:
        counts[d.change] = counts.get(d.change, 0) + 1
    lines.append("  " + "  ".join(f"{k} {v}" for k, v in counts.items()))
    for d in deltas:
        if d.change == "same":
            continue
        detail = f"{d.before} -> {d.after}" if d.before and d.after else (d.after or d.before)
        note = f"  ({d.note})" if d.note else ""
        lines.append(f"  {d.change:9} {d.control_id} {d.title}: {detail}{note}")
    return "\n".join(lines) + "\n"


__all__ = [
    "report_dict",
    "to_json",
    "to_text",
    "to_csv",
    "to_sarif",
    "drift_dict",
    "drift_text",
    "baseline_diff_text",
]
