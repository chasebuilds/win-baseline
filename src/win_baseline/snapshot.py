"""Load sources into a snapshot and merge them with documented precedence.

Precedence (lowest to highest): local < site < domain < ou. This mirrors the order
Microsoft documents for applying Group Policy ("Local policy settings, Site policy
settings, Domain policy settings, OU policy settings"), where later settings
overwrite earlier ones. Sources in the same layer apply in the order given, so a
later file wins. Within one file, operations apply top to bottom, so a value set
after a **DelVals entry survives it.

Every setting keeps its full history (which source set or deleted it, in order),
which is the provenance shown in reports.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from win_baseline.model import (
    DeleteKeyOp,
    DeleteValueOp,
    EffectiveSetting,
    ParsedSource,
    ProvenanceEntry,
    SetOp,
    Snapshot,
)
from win_baseline.parsers import load_path
from win_baseline.util import norm_reg_key, safe_join, setting_id

LAYERS = ("local", "site", "domain", "ou")
LAYER_RANK = {name: i for i, name in enumerate(LAYERS)}
LAYER_ALIASES = {"gpo": "domain", "organizational-unit": "ou"}
MANIFEST = "sources.json"


@dataclass
class SourceSpec:
    path: Path
    layer: str = "local"


def parse_spec(text: str) -> SourceSpec:
    """'domain=path/to/gpo' or plain 'path' (layer local)."""
    layer, sep, rest = text.partition("=")
    if sep and layer.strip().lower() in (*LAYERS, *LAYER_ALIASES):
        return SourceSpec(Path(rest), normalize_layer(layer))
    return SourceSpec(Path(text), "local")


def normalize_layer(layer: str) -> str:
    name = layer.strip().lower()
    name = LAYER_ALIASES.get(name, name)
    if name not in LAYER_RANK:
        raise ValueError(f"unknown layer {layer!r}; use one of {', '.join(LAYERS)}")
    return name


def read_manifest(folder: Path) -> tuple[str, list[SourceSpec]]:
    manifest = folder / MANIFEST
    if manifest.is_file():
        doc = json.loads(manifest.read_text(encoding="utf-8"))
        specs = [SourceSpec(safe_join(folder, s["path"]), normalize_layer(s.get("layer", "local"))) for s in doc["sources"]]
        return str(doc.get("name") or folder.name), specs
    specs = []
    for child in sorted(folder.iterdir()):
        if child.name.startswith(".") or child.name in (MANIFEST, "truth.json"):
            continue
        specs.append(SourceSpec(child, "domain" if child.is_dir() else "local"))
    return folder.name, specs


def load_sources(specs: list[SourceSpec], base: Path | None = None) -> list[ParsedSource]:
    out: list[ParsedSource] = []
    for order, spec in enumerate(specs):
        for src in load_path(spec.path, base):
            src.layer = spec.layer
            src.order = order
            out.append(src)
    return out


def _key_of(sid: str) -> str:
    return sid[4:].rpartition("!")[0]


def merge(sources: list[ParsedSource], name: str = "snapshot") -> Snapshot:
    state: dict[str, EffectiveSetting] = {}
    deleted: dict[str, list[ProvenanceEntry]] = {}
    ordered = sorted(enumerate(sources), key=lambda p: (LAYER_RANK[p[1].layer], p[1].order, p[0]))

    def remove(sid: str, entry: ProvenanceEntry) -> None:
        if sid in state:
            deleted[sid] = [*state.pop(sid).history, entry]
        else:
            deleted.setdefault(sid, []).append(entry)

    for _, src in ordered:
        for op in src.ops:
            if isinstance(op, SetOp):
                sid = setting_id(op.path)
                entry = ProvenanceEntry(src.label, src.layer, "set", op.value, op.raw)
                current = state.get(sid)
                if current is None:
                    state[sid] = EffectiveSetting(op.path, op.value, op.vtype, src.label, src.layer, [*deleted.pop(sid, []), entry])
                else:
                    current.value, current.vtype = op.value, op.vtype
                    current.source, current.layer = src.label, src.layer
                    current.history.append(entry)
            elif isinstance(op, DeleteValueOp):
                remove(setting_id(op.path), ProvenanceEntry(src.label, src.layer, "deleted"))
            elif isinstance(op, DeleteKeyOp):
                key = norm_reg_key(op.key).lower()
                for sid in [s for s in state if s.startswith("reg:")]:
                    k = _key_of(sid)
                    if k == key or (op.subkeys and k.startswith(key + "\\")):
                        remove(sid, ProvenanceEntry(src.label, src.layer, "deleted"))
    families = set().union(*(s.families for s in sources)) if sources else set()
    return Snapshot(name=name, sources=sources, settings=state, deleted=deleted, families=families)


def load_snapshot(folder: Path | None = None, specs: list[SourceSpec] | None = None, name: str | None = None) -> Snapshot:
    specs = list(specs or [])
    base = None
    snap_name = name
    if folder is not None:
        snap_name, manifest_specs = read_manifest(folder)
        specs = manifest_specs + specs
        base = folder
    if not specs:
        raise ValueError("no sources given")
    return merge(load_sources(specs, base), snap_name or name or "snapshot")
