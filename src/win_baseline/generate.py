"""Synthetic exports for fake machines, and the precision/recall eval built on them.

Every machine is a folder with a sources.json manifest, local exports (secedit INF in
UTF-16 LE, a .reg file in version 5 or REGEDIT4 form, an auditpol CSV) and a GPO
backup folder (Registry.pol, GptTmpl.inf, audit.csv). A truth.json file records the
status each control should get, so the eval can score the comparator.

Scenarios per control:
  clean        local value complies, no GPO entry                -> pass
  masked       local value violates, GPO sets a compliant value  -> pass (precedence)
  gpo_good     only the GPO sets a compliant value               -> pass
  local_bad    local value violates, no GPO entry                -> fail
  gpo_bad      local value complies, GPO sets a violating value  -> fail (precedence)
  absent       nobody sets the value                             -> missing
  gpo_delete   local value complies, GPO deletes it (**del.)     -> missing

All identities are synthetic: machine names WS-SYNTH-NNN, the domain SID
S-1-5-21-1111111111-2222222222-3333333333 and made-up audit subcategory GUIDs.
"""

from __future__ import annotations

import json
import random
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from win_baseline.baseline import Baseline, Control, load_baseline
from win_baseline.evaluate import evaluate
from win_baseline.model import REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ
from win_baseline.parsers.auditcsv import render_audit_csv
from win_baseline.parsers.inf import encode_utf16_bom, render_inf
from win_baseline.parsers.pol import build_pol
from win_baseline.parsers.regfile import encode_reg, render_reg
from win_baseline.sids import WELL_KNOWN
from win_baseline.snapshot import load_snapshot, load_sources, merge, read_manifest
from win_baseline.util import norm_reg_key

SYNTH_DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"
HELPDESK_SID = f"{SYNTH_DOMAIN}-1105"
GPO_GUID = "{00000000-0000-4000-8000-00000000c0de}"
ABSENT = object()
DELETE = object()

PASS_SCENARIOS = ("clean", "masked", "gpo_good")
DEVIATION_SCENARIOS = ("local_bad", "gpo_bad", "absent", "gpo_delete")
TRUTH = {
    "clean": "pass",
    "masked": "pass",
    "gpo_good": "pass",
    "local_bad": "fail",
    "gpo_bad": "fail",
    "absent": "missing",
    "gpo_delete": "missing",
}


def synth_guid(name: str) -> str:
    n = sum((i + 1) * ord(ch) for i, ch in enumerate(name)) & 0xFFFFFFFFFFFF
    return f"{{00000000-0000-4000-8000-{n:012x}}}"


def compliant_value(c: Control, rng: random.Random) -> Any:
    exp = c.expected
    if c.op in ("equals", "at_least", "at_most"):
        return exp
    if c.op == "between":
        return rng.randint(exp[0], exp[1])
    if c.op == "one_of":
        return rng.choice(exp)
    if c.op == "bits_all":
        return 3 if rng.random() < 0.5 else exp
    if c.op == "only_sids":
        return exp
    if c.op == "excludes_sids":
        return frozenset({"S-1-5-32-544", "S-1-5-11"}) - exp
    return exp | {"S-1-5-113"} if rng.random() < 0.5 else exp  # contains_sids


def violating_value(c: Control, rng: random.Random) -> Any:
    exp = c.expected
    if c.op == "equals":
        if isinstance(exp, int):
            return 0 if exp != 0 else 1
        return f"{exp}-not"
    if c.op == "at_least":
        return max(exp - rng.randint(1, 6), 0)
    if c.op == "at_most":
        return exp + rng.randint(1, 6)
    if c.op == "between":
        return 0 if exp[0] > 0 else exp[1] + 1
    if c.op == "one_of":
        return 0 if 0 not in exp else max(exp) + 1
    if c.op == "bits_all":
        return (3 ^ exp) or 0
    if c.op == "only_sids":
        return exp | {HELPDESK_SID}
    if c.op == "excludes_sids":
        return frozenset({"S-1-5-32-544", next(iter(sorted(exp)))})
    return frozenset()  # contains_sids: nobody holds the right


def allowed_scenarios(c: Control, deviate: bool) -> tuple[str, ...]:
    if not deviate:
        return PASS_SCENARIOS
    out = ["local_bad", "gpo_bad"]
    if c.family != "right":
        out.append("absent")  # an absent right means an empty set, not missing
    if c.family == "reg":
        out.append("gpo_delete")
    return tuple(out)


@dataclass
class MachineFiles:
    name: str
    rng: random.Random
    case_noise: bool
    system_access: dict[str, Any] = field(default_factory=dict)
    gpo_system_access: dict[str, Any] = field(default_factory=dict)
    inf_registry: list[tuple[str, str, int, Any]] = field(default_factory=list)
    rights: dict[str, list[str]] = field(default_factory=dict)
    gpo_rights: dict[str, list[str]] = field(default_factory=dict)
    reg_keys: dict[str, list[tuple[str, int | None, Any]]] = field(default_factory=dict)
    pol: list[tuple[str, str, int, Any]] = field(default_factory=list)
    audit: list[tuple[str, str, int]] = field(default_factory=list)
    gpo_audit: list[tuple[str, str, int]] = field(default_factory=list)

    def key_text(self, key: str) -> str:
        key = norm_reg_key(key)
        if not self.case_noise:
            return key
        hive, _, rest = key.partition("\\")
        parts = [p.lower() if self.rng.random() < 0.5 else p.upper() for p in rest.split("\\")]
        return "\\".join([{"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}.get(hive, hive), *parts])

    def principals(self, sids: Any) -> list[str]:
        out = []
        for sid in sorted(sids):
            name = WELL_KNOWN.get(sid)
            out.append(name if name and self.rng.random() < 0.4 else f"*{sid}")
        return out


def _reg_type(c: Control, value: Any) -> int:
    return {"REG_SZ": REG_SZ, "REG_EXPAND_SZ": REG_EXPAND_SZ, "REG_MULTI_SZ": REG_MULTI_SZ, "REG_QWORD": REG_QWORD}.get(
        c.value_type.upper(), REG_SZ if isinstance(value, str) else REG_DWORD
    )


def place(m: MachineFiles, c: Control, local: Any, gpo: Any) -> None:
    family, _, rest = c.setting.partition(":")
    family = family.lower()
    if family == "secedit":
        _, _, name = rest.partition("!")
        if local is not ABSENT:
            m.system_access[name] = local
        if gpo is not ABSENT:
            m.gpo_system_access[name] = gpo
    elif family == "right":
        if local is not ABSENT and local:
            m.rights[rest] = m.principals(local)
        if gpo is not ABSENT:
            m.gpo_rights[rest] = m.principals(gpo)
    elif family == "audit":
        if local is not ABSENT:
            m.audit.append((rest, synth_guid(rest), local))
        if gpo is not ABSENT:
            m.gpo_audit.append((rest, synth_guid(rest), gpo))
    elif family == "reg":
        key, _, name = rest.rpartition("!")
        if local is not ABSENT:
            vtype = _reg_type(c, local)
            policy_key = "\\policies\\" in key.lower()
            if not policy_key and m.rng.random() < 0.4:
                m.inf_registry.append((key, name, vtype, local))
            else:
                m.reg_keys.setdefault(m.key_text(key), []).append((name, vtype, local))
        if gpo is DELETE:
            m.pol.append((norm_reg_key(key).split("\\", 1)[1], f"**del.{name}", REG_SZ, " "))
        elif gpo is not ABSENT:
            m.pol.append((norm_reg_key(key).split("\\", 1)[1], name, _reg_type(c, gpo), gpo))


def _noise(m: MachineFiles) -> None:
    """Values the baseline does not check, chosen to exercise every parser path."""
    m.reg_keys.setdefault("HKEY_LOCAL_MACHINE\\SOFTWARE\\ExampleVendor\\Agent", []).extend(
        [
            ("InstallPath", REG_EXPAND_SZ, "%ProgramFiles%\\ExampleVendor\\Agent"),
            ("Servers", REG_MULTI_SZ, tuple(f"telemetry-{i:02d}.example.com" for i in range(6))),
            ("Build", REG_QWORD, 0x1_0000_0001),
            ("Blob", REG_BINARY, bytes(range(40))),
            ("", REG_SZ, 'default "quoted" value \\ with backslash'),
            ("Stale", None, None),
        ]
    )
    m.system_access.setdefault("NewGuestName", "Visitor")
    m.pol.append(("Software\\Policies\\ExampleVendor\\Agent", "**delvals.", REG_SZ, " "))
    m.pol.append(("Software\\Policies\\ExampleVendor\\Agent", "Channel", REG_SZ, "stable"))


def build_machine(baseline: Baseline, out: Path, name: str, rng: random.Random, deviations: int) -> dict[str, Any]:
    m = MachineFiles(name, rng, case_noise=rng.random() < 0.5)
    deviated = set(rng.sample([c.id for c in baseline.controls], deviations)) if deviations else set()
    truth: dict[str, dict[str, str]] = {}
    for c in baseline.controls:
        deviate = c.id in deviated
        options = allowed_scenarios(c, deviate)
        weights = [0.7, 0.15, 0.15] if not deviate else None
        scenario = rng.choices(options, weights=weights)[0]
        good, bad = compliant_value(c, rng), violating_value(c, rng)
        local, gpo = {
            "clean": (good, ABSENT),
            "masked": (bad, good),
            "gpo_good": (ABSENT, good),
            "local_bad": (bad, ABSENT),
            "gpo_bad": (good, bad),
            "absent": (ABSENT, ABSENT),
            "gpo_delete": (good, DELETE),
        }[scenario]
        place(m, c, local, gpo)
        truth[c.id] = {"status": TRUTH[scenario], "scenario": scenario}
    _noise(m)

    local_dir = out / "local"
    gpo_dir = out / "gpo" / GPO_GUID / "DomainSysvol" / "GPO" / "Machine"
    sec_dir = gpo_dir / "microsoft" / "windows nt" / "SecEdit"
    audit_dir = gpo_dir / "microsoft" / "windows nt" / "Audit"
    for d in (local_dir, sec_dir, audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    inf = render_inf(
        system_access=m.system_access,
        event_audit={"AuditSystemEvents": 0, "AuditLogonEvents": 3, "AuditPolicyChange": 1},
        registry_values=m.inf_registry,
        privilege_rights={"SeShutdownPrivilege": ["*S-1-5-32-544", "*S-1-5-32-545"], **m.rights},
    )
    (local_dir / "secedit.inf").write_bytes(encode_utf16_bom(inf))
    version = 5 if rng.random() < 0.6 else 4
    reg_text = render_reg(
        [(k, v) for k, v in m.reg_keys.items()],
        version=version,
        delete_keys=["HKEY_LOCAL_MACHINE\\SOFTWARE\\ExampleVendor\\Legacy"],
    )
    (local_dir / "machine.reg").write_bytes(encode_reg(reg_text, version))
    (local_dir / "audit.csv").write_text(
        render_audit_csv(m.audit, machine=name, options={"CrashOnAuditFail": "0"}), encoding="utf-8", newline=""
    )
    (gpo_dir / "registry.pol").write_bytes(build_pol(m.pol))
    gpt = render_inf(system_access=m.gpo_system_access, privilege_rights=m.gpo_rights)
    (sec_dir / "GptTmpl.inf").write_bytes(encode_utf16_bom(gpt))
    if m.gpo_audit:
        (audit_dir / "audit.csv").write_text(render_audit_csv(m.gpo_audit, machine=""), encoding="utf-8", newline="")
    manifest = {
        "name": name,
        "sources": [
            {"layer": "local", "path": "local/secedit.inf"},
            {"layer": "local", "path": "local/machine.reg"},
            {"layer": "local", "path": "local/audit.csv"},
            {"layer": "domain", "path": f"gpo/{GPO_GUID}"},
        ],
    }
    (out / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "truth.json").write_text(json.dumps({"machine": name, "controls": truth}, indent=2) + "\n", encoding="utf-8")
    return truth


def generate(
    out: Path, seed: int, machines: int = 8, compliant: int = 2, baseline: Baseline | None = None, max_deviations: int = 8
) -> list[Path]:
    """Write machines into out/; the first `compliant` machines have no deviations."""
    baseline = baseline or load_baseline()
    folders = []
    for i in range(machines):
        rng = random.Random(seed * 10_007 + i)
        name = f"WS-SYNTH-{seed:02d}{i:02d}"
        folder = out / name
        n_dev = 0 if i < compliant else rng.randint(1, min(max_deviations, len(baseline.controls)))
        build_machine(baseline, folder, name, rng, n_dev)
        folders.append(folder)
    return folders


# ---------------------------------------------------------------- eval


@dataclass
class ControlStats:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    exact: int = 0
    total: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


def _naive_snapshot(folder: Path):
    """Ablation: ignore layers and let the local exports apply last, as a tool without precedence might."""
    _, specs = read_manifest(folder)
    sources = load_sources(specs, folder)
    for src in sources:
        src.layer, src.order = "local", -src.order
    return merge(sources, folder.name)


def run_eval(
    seeds: list[int], machines: int = 10, compliant: int = 2, baseline: Baseline | None = None, naive: bool = False
) -> dict[str, Any]:
    """Score the comparator on synthetic machines. naive=True disables precedence as an ablation."""
    baseline = baseline or load_baseline()
    per_control = {c.id: ControlStats() for c in baseline.controls}
    per_seed = []
    compliant_fp = 0
    scenario_hits: dict[str, list[int]] = {}
    for seed in seeds:
        seed_stats = ControlStats()
        with tempfile.TemporaryDirectory(prefix="win-baseline-eval-") as tmp:
            for idx, folder in enumerate(generate(Path(tmp), seed, machines, compliant, baseline)):
                truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))["controls"]
                report = evaluate(_naive_snapshot(folder) if naive else load_snapshot(folder), baseline)
                for r in report.results:
                    t = truth[r.control.id]
                    actual_bad = t["status"] != "pass"
                    predicted_bad = r.status in ("fail", "missing")
                    for s in (per_control[r.control.id], seed_stats):
                        s.total += 1
                        s.exact += r.status == t["status"]
                        if actual_bad and predicted_bad:
                            s.tp += 1
                        elif predicted_bad:
                            s.fp += 1
                        elif actual_bad:
                            s.fn += 1
                        else:
                            s.tn += 1
                    hits = scenario_hits.setdefault(t["scenario"], [0, 0])
                    hits[0] += r.status == t["status"]
                    hits[1] += 1
                    if idx < compliant and predicted_bad:
                        compliant_fp += 1
        per_seed.append({"seed": seed, **_stats_dict(seed_stats)})
    overall = ControlStats()
    for s in per_control.values():
        for f in ("tp", "fp", "fn", "tn", "exact", "total"):
            setattr(overall, f, getattr(overall, f) + getattr(s, f))
    return {
        "mode": "naive (no precedence, ablation)" if naive else "precedence",
        "seeds": seeds,
        "machines_per_seed": machines,
        "compliant_per_seed": compliant,
        "overall": _stats_dict(overall),
        "compliant_machine_false_positives": compliant_fp,
        "per_seed": per_seed,
        "per_control": {cid: _stats_dict(s) for cid, s in per_control.items()},
        "per_scenario": {k: {"exact": v[0], "total": v[1]} for k, v in sorted(scenario_hits.items())},
    }


def _stats_dict(s: ControlStats) -> dict[str, Any]:
    return {
        "tp": s.tp,
        "fp": s.fp,
        "fn": s.fn,
        "tn": s.tn,
        "precision": None if s.precision is None else round(s.precision, 4),
        "recall": None if s.recall is None else round(s.recall, 4),
        "status_accuracy": round(s.exact / s.total, 4) if s.total else None,
    }


def eval_markdown(result: dict[str, Any]) -> str:
    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{100 * x:.1f}%"

    o = result["overall"]
    lines = [
        f"Mode: {result['mode']}. "
        f"Seeds {', '.join(map(str, result['seeds']))}; {result['machines_per_seed']} machines per seed, "
        f"{result['compliant_per_seed']} fully compliant.",
        "",
        f"Overall: precision {pct(o['precision'])}, recall {pct(o['recall'])}, exact status {pct(o['status_accuracy'])} "
        f"(TP {o['tp']}, FP {o['fp']}, FN {o['fn']}, TN {o['tn']}).",
        f"False positives on fully compliant machines: {result['compliant_machine_false_positives']}.",
        "",
        "| Control | TP | FP | FN | Precision | Recall | Exact status |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for cid, s in result["per_control"].items():
        lines.append(
            f"| {cid} | {s['tp']} | {s['fp']} | {s['fn']} | {pct(s['precision'])} | {pct(s['recall'])} | {pct(s['status_accuracy'])} |"
        )
    lines += ["", "| Scenario | Exact status |", "|---|---:|"]
    for k, v in result["per_scenario"].items():
        lines.append(f"| {k} | {v['exact']}/{v['total']} |")
    return "\n".join(lines) + "\n"
