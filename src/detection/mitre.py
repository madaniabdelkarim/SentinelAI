"""
SentinelAI — MITRE ATT&CK mapping.

Structured mapping between detection rules and ATT&CK Enterprise techniques.

Source and version
------------------
- Source: https://attack.mitre.org/ (ATT&CK Enterprise matrix)
- Every technique ID in this module was verified to resolve on
  attack.mitre.org at implementation time (2026-12-23, website era v20.1).
- Technique IDs are stable identifiers: they are not renumbered between
  ATT&CK versions. Names/tactics below reflect the Enterprise matrix.
- Sub-technique URLs use the /techniques/TXXXX/YYY/ form.

This mapping is informational. A rule firing does not prove the technique
occurred — it indicates activity *consistent with* the technique, subject
to analyst verification.
"""

from __future__ import annotations

import re
from typing import Any

ATTACK_SOURCE = "MITRE ATT&CK Enterprise (https://attack.mitre.org/)"
ATTACK_VERIFIED_DATE = "2026-12-23"


def _url(technique_id: str) -> str:
    if "." in technique_id:
        parent, sub = technique_id.split(".", 1)
        return f"https://attack.mitre.org/techniques/{parent}/{sub}/"
    return f"https://attack.mitre.org/techniques/{technique_id}/"


# id -> (name, tactics)
_TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1110": ("Brute Force", ("Credential Access",)),
    "T1110.001": ("Brute Force: Password Guessing", ("Credential Access",)),
    "T1110.003": ("Brute Force: Password Spraying", ("Credential Access",)),
    "T1110.004": ("Brute Force: Credential Stuffing", ("Credential Access",)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", ("Execution",)),
    "T1027": ("Obfuscated Files or Information", ("Defense Evasion",)),
    "T1105": ("Ingress Tool Transfer", ("Command and Control",)),
    "T1078": ("Valid Accounts", ("Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access")),
    "T1571": ("Non-Standard Port", ("Command and Control",)),
    "T1071": ("Application Layer Protocol", ("Command and Control",)),
    "T1071.001": ("Application Layer Protocol: Web Protocols", ("Command and Control",)),
    "T1046": ("Network Service Discovery", ("Discovery",)),
    "T1098": ("Account Manipulation", ("Persistence", "Privilege Escalation")),
    "T1543.003": ("Create or Modify System Process: Windows Service", ("Persistence", "Privilege Escalation")),
    "T1068": ("Exploitation for Privilege Escalation", ("Privilege Escalation",)),
    "T1136.001": ("Create Account: Local Account", ("Persistence",)),
}


def technique_info(technique_id: str) -> dict[str, Any] | None:
    """Return structured info for a known technique, or None.

    Only IDs present in the verified table are returned — this module
    deliberately refuses to serve invented technique IDs.
    """
    entry = _TECHNIQUES.get(technique_id)
    if entry is None:
        return None
    name, tactics = entry
    return {
        "technique_id": technique_id,
        "technique_name": name,
        "tactics": list(tactics),
        "reference_url": _url(technique_id),
        "source": ATTACK_SOURCE,
    }


# rule_id -> technique IDs (primary first)
RULE_TECHNIQUES: dict[str, list[str]] = {
    "SA-0001": ["T1110", "T1110.001"],
    "SA-0002": ["T1110.003"],
    "SA-0003": ["T1059.001"],          # + T1027 / T1105 added contextually
    "SA-0004": ["T1078", "T1110.001"],
    "SA-0005": ["T1078"],
    "SA-0006": ["T1078"],
    "SA-0007": ["T1571"],
    "SA-0008": ["T1046", "T1071"],
    "SA-0009": ["T1068"],
    "SA-0010": ["T1543.003"],
    "SA-0011": ["T1098"],
    "SA-0012": ["T1136.001"],
}


def techniques_for_rule(rule_id: str, extra: list[str] | None = None) -> list[dict[str, Any]]:
    """Structured technique list for a rule, with optional contextual extras
    (e.g. T1027 when an encoded command was actually observed)."""
    ids = list(RULE_TECHNIQUES.get(rule_id, []))
    for tid in extra or []:
        if tid not in ids:
            ids.append(tid)
    return [info for tid in ids if (info := technique_info(tid)) is not None]


def techniques_from_sigma_tags(tags: list[str]) -> list[dict[str, Any]]:
    """Map Sigma rule tags to verified technique info.

    Handles both common tag forms:
      attack.t1110.003               (technique directly)
      attack.credential_access.t1110 (tactic + technique)
    Unknown IDs are skipped, never invented.
    """
    out: list[dict[str, Any]] = []
    for tag in tags:
        parts = tag.lower().split(".")
        if not parts or parts[0] != "attack":
            continue
        for i, part in enumerate(parts[1:], start=1):
            if re.fullmatch(r"t\d{4}", part):
                tid = part.upper()
                if i + 1 < len(parts) and parts[i + 1].isdigit():
                    tid = f"{tid}.{parts[i + 1]}"
                info = technique_info(tid)
                if info and info not in out:
                    out.append(info)
                break
    return out
