"""Principal normalization for user-rights assignments.

secedit exports write principals either as "*S-1-..." (a SID) or as an account
name. Comparisons work on SIDs, so well-known names are mapped to their
well-known SIDs. Names that cannot be resolved offline stay as "name:<lower>".
The table below lists well-known SIDs as documented in Microsoft Learn,
"Security identifiers" (understand-security-identifiers).
"""

from __future__ import annotations

import re

WELL_KNOWN = {
    "S-1-1-0": "Everyone",
    "S-1-5-2": "Network",
    "S-1-5-4": "Interactive",
    "S-1-5-6": "Service",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "System",
    "S-1-5-19": "Local Service",
    "S-1-5-20": "Network Service",
    "S-1-5-113": "Local account",
    "S-1-5-114": "Local account and member of Administrators group",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-559": "Performance Log Users",
    "S-1-5-32-568": "IIS_IUSRS",
    "S-1-5-80-0": "All Services",
}

_ALIASES = {
    "world": "S-1-1-0",
    "nt authority\\authenticated users": "S-1-5-11",
    "nt authority\\system": "S-1-5-18",
    "localsystem": "S-1-5-18",
    "nt authority\\local service": "S-1-5-19",
    "localservice": "S-1-5-19",
    "nt authority\\network service": "S-1-5-20",
    "networkservice": "S-1-5-20",
    "builtin\\administrators": "S-1-5-32-544",
    "builtin\\users": "S-1-5-32-545",
    "builtin\\guests": "S-1-5-32-546",
    "builtin\\backup operators": "S-1-5-32-551",
    "builtin\\remote desktop users": "S-1-5-32-555",
}

NAME_TO_SID = {name.lower(): sid for sid, name in WELL_KNOWN.items()} | _ALIASES

_SID_RE = re.compile(r"^S-1-\d+(-\d+)*$", re.IGNORECASE)


def normalize_principal(token: str) -> str:
    """'*S-1-5-32-544' -> 'S-1-5-32-544'; 'Administrators' -> 'S-1-5-32-544'; else 'name:<lower>'."""
    text = token.strip().strip('"').strip()
    if text.startswith("*"):
        text = text[1:].strip()
    if _SID_RE.match(text):
        return text.upper()
    sid = NAME_TO_SID.get(text.lower())
    return sid if sid else f"name:{text.lower()}"


def principal_label(principal: str) -> str:
    if principal.startswith("name:"):
        return principal[5:]
    name = WELL_KNOWN.get(principal)
    return f"{name} ({principal})" if name else principal


def parse_principals(value: str) -> frozenset[str]:
    return frozenset(normalize_principal(t) for t in value.split(",") if t.strip())
