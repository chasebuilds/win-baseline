"""Core data types shared by parsers, the merge step and the evaluator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Registry value types (WinNT.h numbering, as used by .reg hex(N) and Registry.pol).
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_LINK = 6
REG_MULTI_SZ = 7
REG_QWORD = 11

REG_TYPE_NAMES = {
    REG_NONE: "REG_NONE",
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD",
    REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    REG_LINK: "REG_LINK",
    REG_MULTI_SZ: "REG_MULTI_SZ",
    REG_QWORD: "REG_QWORD",
}

FAMILIES = ("reg", "secedit", "right", "audit", "auditopt")


@dataclass(frozen=True)
class SetOp:
    """A source assigns a value to a setting."""

    path: str
    value: Any
    vtype: str = ""  # e.g. REG_DWORD, or "" for non-registry settings
    raw: str = ""  # original text, for display


@dataclass(frozen=True)
class DeleteValueOp:
    """A source removes one setting (.reg "name"=-, Registry.pol **del.name)."""

    path: str


@dataclass(frozen=True)
class DeleteKeyOp:
    """A source removes every value under a registry key (and, if subkeys, its subtree)."""

    key: str  # normalized key text, e.g. HKLM\Software\X
    subkeys: bool = True


Op = SetOp | DeleteValueOp | DeleteKeyOp


@dataclass
class ParsedSource:
    """The ordered operations one exported file contributes."""

    label: str  # display name (relative path or file name, never absolute)
    kind: str  # secedit-inf, reg, auditpol-csv, registry-pol, gpttmpl-inf
    families: set[str]
    ops: list[Op] = field(default_factory=list)
    encoding: str = ""
    warnings: list[str] = field(default_factory=list)
    layer: str = "local"
    order: int = 0


@dataclass
class ProvenanceEntry:
    source: str
    layer: str
    action: str  # "set" or "deleted"
    value: Any = None
    raw: str = ""


@dataclass
class EffectiveSetting:
    path: str  # display path as first seen
    value: Any
    vtype: str
    source: str
    layer: str
    history: list[ProvenanceEntry] = field(default_factory=list)

    @property
    def conflict(self) -> bool:
        values = {repr(h.value) for h in self.history if h.action == "set"}
        return len(values) > 1 or any(h.action == "deleted" for h in self.history)


@dataclass
class Snapshot:
    name: str
    sources: list[ParsedSource]
    settings: dict[str, EffectiveSetting]  # keyed by setting_id
    deleted: dict[str, list[ProvenanceEntry]]  # settings removed by a higher layer
    families: set[str]
