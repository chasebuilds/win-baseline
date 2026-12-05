"""Command line interface. Every command reads files only; none touches the live system."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from win_baseline import __version__
from win_baseline.baseline import SEVERITIES, BaselineError, load_baseline
from win_baseline.diff import baseline_diff, snapshot_drift
from win_baseline.evaluate import evaluate
from win_baseline.generate import eval_markdown, generate, run_eval
from win_baseline.html import to_html
from win_baseline.parsers import SourceError
from win_baseline.remediation import drafts
from win_baseline.report import baseline_diff_text, drift_dict, drift_text, plain, to_csv, to_json, to_sarif, to_text
from win_baseline.snapshot import load_snapshot, parse_spec

FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif, "csv": to_csv, "html": to_html}


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(text, encoding="utf-8", newline="")
    else:
        sys.stdout.write(text)


def _add_sources(p: argparse.ArgumentParser, prefix: str = "") -> None:
    flag = prefix.replace("_", "-")
    p.add_argument(f"--{flag}snapshot", dest=f"{prefix}snapshot", metavar="DIR", help="folder with exports (and optionally sources.json)")
    p.add_argument(
        f"--{flag}source",
        dest=f"{prefix}source",
        metavar="[LAYER=]PATH",
        action="append",
        default=[],
        help="an export file or GPO backup folder; LAYER is local, site, domain or ou (default local). Repeatable.",
    )


def _snapshot(args: argparse.Namespace, prefix: str = ""):
    folder = getattr(args, f"{prefix}snapshot")
    specs = [parse_spec(s) for s in getattr(args, f"{prefix}source")]
    return load_snapshot(Path(folder) if folder else None, specs)


def cmd_check(args: argparse.Namespace) -> int:
    baseline = load_baseline(Path(args.baseline) if args.baseline else None)
    report = evaluate(_snapshot(args), baseline)
    text = to_text(report, verbose=args.verbose) if args.format == "text" else FORMATS[args.format](report)
    _emit(text, args.output)
    if args.drafts:
        out = Path(args.drafts)
        out.mkdir(parents=True, exist_ok=True)
        for name, body in drafts(report).items():
            (out / name).write_text(body, encoding="utf-8", newline="")
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        bad = [r for r in report.results if r.status in ("fail", "missing") and SEVERITIES.index(r.control.severity) <= limit]
        return 1 if bad else 0
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    snap = _snapshot(args)
    rows = []
    for setting in sorted(snap.settings.values(), key=lambda s: s.path.lower()):
        rows.append(
            {
                "setting": setting.path,
                "value": plain(setting.value),
                "type": setting.vtype,
                "source": setting.source,
                "layer": setting.layer,
                "history": [{"source": h.source, "layer": h.layer, "action": h.action, "value": plain(h.value)} for h in setting.history],
            }
        )
    if args.format == "json":
        _emit(json.dumps({"snapshot": snap.name, "settings": rows}, indent=2, ensure_ascii=False) + "\n", args.output)
    else:
        lines = [f"{snap.name}: {len(rows)} effective settings"]
        for r in rows:
            extra = f"  [overrides {len(r['history']) - 1}]" if len(r["history"]) > 1 else ""
            lines.append(f"  {r['setting']} = {r['value']}  ({r['source']}, {r['layer']}){extra}")
        _emit("\n".join(lines) + "\n", args.output)
    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    before = _snapshot(args, "before_")
    after = _snapshot(args, "after_")
    baseline = load_baseline(Path(args.baseline) if args.baseline else None) if (args.baseline or args.with_baseline) else None
    drift = snapshot_drift(before, after, baseline)
    text = json.dumps(drift_dict(drift), indent=2, ensure_ascii=False) + "\n" if args.format == "json" else drift_text(drift)
    _emit(text, args.output)
    return 0


def cmd_baseline_diff(args: argparse.Namespace) -> int:
    old, new = load_baseline(Path(args.old)), load_baseline(Path(args.new))
    deltas = baseline_diff(old, new)
    if args.format == "json":
        text = json.dumps([d.__dict__ for d in deltas], indent=2, ensure_ascii=False) + "\n"
    else:
        text = baseline_diff_text(deltas, old.label, new.label)
    _emit(text, args.output)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    baseline = load_baseline(Path(args.baseline) if args.baseline else None)
    out = Path(args.out)
    folders = generate(out, args.seed, args.machines, args.compliant, baseline)
    print(f"wrote {len(folders)} synthetic machines under {out.name}/ (seed {args.seed})")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    baseline = load_baseline(Path(args.baseline) if args.baseline else None)
    result = run_eval(args.seeds, args.machines, args.compliant, baseline, naive=args.no_precedence)
    text = json.dumps(result, indent=2) + "\n" if args.format == "json" else eval_markdown(result)
    _emit(text, args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="win-baseline",
        description="Offline Windows hardening comparator. Reads exported files only; never reads or changes a live system.",
    )
    p.add_argument("--version", action="version", version=f"win-baseline {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="compare a snapshot with a baseline")
    _add_sources(c)
    c.add_argument("--baseline", help="TOML or JSON baseline (default: bundled illustrative example)")
    c.add_argument("--format", choices=sorted(FORMATS), default="text")
    c.add_argument("--output", "-o", help="write the report here instead of stdout")
    c.add_argument("--drafts", metavar="DIR", help="write remediation DRAFT files (.reg, .inf, audit .csv) here")
    c.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 when a control at or above this severity fails or is missing")
    c.add_argument("--verbose", "-v", action="store_true", help="text format: show passing details and full provenance")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("show", help="print the merged settings with provenance")
    _add_sources(s)
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--output", "-o")
    s.set_defaults(func=cmd_show)

    d = sub.add_parser("drift", help="compare two snapshots")
    _add_sources(d, "before_")
    _add_sources(d, "after_")
    d.add_argument("--baseline", help="also report control status changes against this baseline")
    d.add_argument("--with-baseline", action="store_true", help="use the bundled example baseline for status changes")
    d.add_argument("--format", choices=["text", "json"], default="text")
    d.add_argument("--output", "-o")
    d.set_defaults(func=cmd_drift)

    b = sub.add_parser("baseline-diff", help="what got stricter or looser between two baselines")
    b.add_argument("old")
    b.add_argument("new")
    b.add_argument("--format", choices=["text", "json"], default="text")
    b.add_argument("--output", "-o")
    b.set_defaults(func=cmd_baseline_diff)

    g = sub.add_parser("generate", help="write synthetic exports for fake machines with seeded deviations")
    g.add_argument("--out", required=True)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--machines", type=int, default=6)
    g.add_argument("--compliant", type=int, default=1, help="how many machines have no deviations")
    g.add_argument("--baseline")
    g.set_defaults(func=cmd_generate)

    e = sub.add_parser("eval", help="precision/recall per control on synthetic machines (temp folder, cleaned up)")
    e.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    e.add_argument("--machines", type=int, default=10)
    e.add_argument("--compliant", type=int, default=2)
    e.add_argument("--baseline")
    e.add_argument("--no-precedence", action="store_true", help="ablation: merge without layers to show what precedence buys")
    e.add_argument("--format", choices=["markdown", "json"], default="markdown")
    e.add_argument("--output", "-o")
    e.set_defaults(func=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (BaselineError, SourceError, ValueError, OSError) as exc:
        print(f"win-baseline: error: {exc}", file=sys.stderr)
        return 2
