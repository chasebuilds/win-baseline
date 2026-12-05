"""`auditpol /backup` CSV files (also found as audit.csv inside GPO backups).

Columns expected: Machine Name, Policy Target, Subcategory, Subcategory GUID,
Inclusion Setting, Exclusion Setting, Setting Value. Subcategory rows carry a
GUID and a Setting Value bitmask (1 success, 2 failure, 3 both). Option rows
(Subcategory "Option:<Name>") have no GUID and are kept as auditopt:<Name>.
Rows with Policy Target "User" (per-user policy) are skipped.
"""

from __future__ import annotations

import csv
import io

from win_baseline.model import ParsedSource, SetOp
from win_baseline.util import decode_text

COLUMNS = [
    "Machine Name",
    "Policy Target",
    "Subcategory",
    "Subcategory GUID",
    "Inclusion Setting",
    "Exclusion Setting",
    "Setting Value",
]

INCLUSION_TEXT = {0: "No Auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}
_TEXT_TO_BITS = {v.lower(): k for k, v in INCLUSION_TEXT.items()}


class AuditCsvError(ValueError):
    pass


def _bits(row: dict[str, str]) -> int | None:
    value = (row.get("Setting Value") or "").strip()
    if value.isdigit():
        return int(value)
    return _TEXT_TO_BITS.get((row.get("Inclusion Setting") or "").strip().lower())


def parse_audit_csv(data: bytes, label: str, kind: str = "auditpol-csv") -> ParsedSource:
    text, encoding = decode_text(data)
    reader = csv.DictReader(io.StringIO(text))
    fields = [f.strip() for f in (reader.fieldnames or [])]
    if "Subcategory" not in fields or "Setting Value" not in fields:
        raise AuditCsvError("not an auditpol backup: missing Subcategory / Setting Value columns")
    reader.fieldnames = fields
    src = ParsedSource(label=label, kind=kind, families={"audit", "auditopt"}, encoding=encoding)
    for lineno, row in enumerate(reader, 2):
        target = (row.get("Policy Target") or "").strip().lower()
        name = (row.get("Subcategory") or "").strip()
        if not name or target == "user":
            continue
        guid = (row.get("Subcategory GUID") or "").strip()
        if name.lower().startswith("option:") or not guid:
            opt = name.split(":", 1)[1].strip() if ":" in name else name
            src.ops.append(SetOp(f"auditopt:{opt}", (row.get("Setting Value") or "").strip(), "", name))
            continue
        bits = _bits(row)
        if bits is None or bits not in INCLUSION_TEXT:
            src.warnings.append(f"row {lineno}: cannot read setting for {name!r}")
            continue
        src.ops.append(SetOp(f"audit:{name}", bits, "", f"{INCLUSION_TEXT[bits]} {guid}"))
    return src


def render_audit_csv(rows: list[tuple[str, str, int]], machine: str = "WS-EXAMPLE-01", options: dict[str, str] | None = None) -> str:
    """rows: [(subcategory, guid, bits)]. Returns CSV text with CRLF line ends."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for name, guid, bits in rows:
        writer.writerow([machine, "System", name, guid, INCLUSION_TEXT[bits], "", bits])
    for opt, value in (options or {}).items():
        writer.writerow([machine, "", f"Option:{opt}", "", "Disabled" if value == "0" else "Enabled", "", value])
    return buf.getvalue()
