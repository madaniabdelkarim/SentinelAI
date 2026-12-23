"""
SentinelAI — Sigma-compatible detection rule support (documented subset).

This module implements a *subset* of the Sigma rule specification
(https://sigmahq.io/, spec: https://sigmahq.io/docs/digging-deeper/rules.html)
sufficient to express field-matching rules against SentinelAI's normalized
event schema. It is NOT a full Sigma backend.

Supported
---------
- YAML rules with: title, id, status, description, level, tags, logsource,
  detection.
- Named searches (e.g. ``selection``, ``filter``) as field maps.
- Value lists (OR by default), field modifiers: ``|contains``,
  ``|startswith``, ``|endswith``, ``|re``, ``|all`` (AND instead of OR).
- Keyword lists (match against description + raw payload, case-insensitive).
- Conditions: a single search name, ``X and Y``, ``X or Y``, ``X and not Y``,
  ``1 of them``, ``all of them``, ``1 of <prefix>*``, ``all of <prefix>*``.
- ``tags`` in the ``attack.<tactic>.<technique>`` form mapped to verified
  MITRE ATT&CK IDs (unknown IDs are skipped, never invented).
- Field lookup checks the normalized event fields and ``raw_data`` keys.

NOT supported (rules using these are rejected at load time with an error)
-------------------------------------------------------------------------
- Aggregations (``|count``, ``|sum``, ...), ``timeframe``, ``near`` conditions,
  Sigma pipelines/correlation rules, backend-specific field names, nested
  condition parentheses beyond the simple forms above.

These limitations are documented in docs/DETECTION_ENGINE.md. Rules shipped
in rules/sigma/ are original rules authored for this project in Sigma syntax.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.detection.mitre import techniques_from_sigma_tags

logger = logging.getLogger(__name__)

_LEVEL_TO_SEVERITY = {
    "informational": "low", "low": "low", "medium": "medium",
    "high": "high", "critical": "critical",
}
_LEVEL_TO_RISK = {"low": 30.0, "medium": 55.0, "high": 75.0, "critical": 90.0}
_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


@dataclass
class SigmaRule:
    title: str
    rule_id: str
    description: str
    level: str
    tags: list[str]
    detection: dict[str, Any]
    condition: str
    source_file: str = ""
    status: str = "experimental"


def _parse_condition(condition: str, search_names: list[str]) -> list[list[str]] | None:
    """Compile a supported condition into disjunctive groups of literals.

    Returns a list of AND-groups; a literal prefixed with '!' is negated.
    Returns None for unsupported conditions.
    """
    cond = condition.strip().lower()
    names = {n.lower() for n in search_names}

    def expand(token: str) -> list[str] | None:
        token = token.strip()
        if token == "them":
            return sorted(names)
        if token.endswith("*"):
            prefix = token[:-1]
            matched = sorted(n for n in names if n.startswith(prefix))
            return matched or None
        return [token] if token in names else None

    # Quantified forms: "1 of them", "all of selection*"
    m = re.fullmatch(r"(1|all)\s+of\s+(\S+)", cond)
    if m:
        quant, token = m.groups()
        expanded = expand(token)
        if expanded is None:
            return None
        if quant == "1":
            return [[n] for n in expanded]  # OR of each
        return [expanded]  # AND of all

    # Boolean forms without parentheses: split on ' or ', then ' and '
    or_groups: list[list[str]] = []
    for or_part in cond.split(" or "):
        and_group: list[str] = []
        for and_part in or_part.split(" and "):
            token = and_part.strip()
            negated = token.startswith("not ")
            if negated:
                token = token[4:].strip()
            expanded = expand(token)
            if expanded is None or len(expanded) != 1:
                return None
            literal = expanded[0]
            and_group.append(f"!{literal}" if negated else literal)
        or_groups.append(and_group)
    return or_groups


def _field_values(event: dict, field_name: str) -> list[Any]:
    """Collect candidate values for a Sigma field from the normalized event
    and its raw payload (case-insensitive key match)."""
    values: list[Any] = []
    fname = field_name.lower()
    for key, value in event.items():
        if key.lower() == fname and key != "raw_data":
            values.append(value)
    raw = event.get("raw_data") or {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if str(key).lower() == fname:
                values.append(value)
    return values


def _match_modifier(value: Any, expected: Any, modifier: str) -> bool:
    v = str(value).lower()
    e = str(expected).lower()
    if modifier == "contains":
        return e in v
    if modifier == "startswith":
        return v.startswith(e)
    if modifier == "endswith":
        return v.endswith(e)
    if modifier == "re":
        try:
            return re.search(str(expected), str(value), re.IGNORECASE) is not None
        except re.error:
            return False
    return v == e


def _eval_search(search: Any, event: dict) -> bool:
    """Evaluate one named search (field map or keyword list) against an event."""
    if isinstance(search, list):
        # Keyword list: OR of case-insensitive substrings over description+raw.
        import json
        haystack = str(event.get("description", "")) + " " + json.dumps(event.get("raw_data", {}), default=str)
        haystack = haystack.lower()
        return any(str(kw).lower() in haystack for kw in search)
    if not isinstance(search, dict):
        return False
    for field_spec, expected in search.items():
        parts = str(field_spec).split("|")
        field_name = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        if any(m not in _SUPPORTED_MODIFIERS for m in modifiers):
            return False
        use_all = "all" in modifiers
        value_mods = [m for m in modifiers if m != "all"]
        modifier = value_mods[0] if value_mods else "equals"
        candidates = _field_values(event, field_name)
        expected_list = expected if isinstance(expected, list) else [expected]
        if not candidates:
            return False
        if use_all:
            ok = all(
                any(_match_modifier(c, exp, modifier) for c in candidates)
                for exp in expected_list
            )
        else:
            ok = any(
                _match_modifier(c, exp, modifier)
                for exp in expected_list
                for c in candidates
            )
        if not ok:
            return False  # all fields in a map must match (AND)
    return True


def _validate_detection(detection: dict) -> str | None:
    """Return an error string if the rule uses unsupported features."""
    if "timeframe" in detection:
        return "timeframe is not supported by this Sigma subset"
    for name, search in detection.items():
        if name == "condition":
            continue
        if isinstance(search, dict):
            for field_spec in search:
                mods = str(field_spec).split("|")[1:]
                for mod in mods:
                    if mod.lower() not in _SUPPORTED_MODIFIERS:
                        return f"unsupported field modifier '|{mod}' (aggregations are not supported)"
        elif not isinstance(search, list):
            return f"search '{name}' must be a field map or keyword list"
    return None


def load_sigma_rules(rules_dir: str | Path) -> tuple[list[SigmaRule], list[str]]:
    """Load and validate all *.yml/*.yaml rules in a directory."""
    rules: list[SigmaRule] = []
    errors: list[str] = []
    directory = Path(rules_dir)
    if not directory.is_dir():
        return rules, errors
    for path in sorted(directory.glob("*.y*ml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError) as exc:
            errors.append(f"{path.name}: YAML parse error ({type(exc).__name__})")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("detection"), dict):
            errors.append(f"{path.name}: missing 'detection' mapping")
            continue
        detection = data["detection"]
        condition = detection.get("condition")
        if not isinstance(condition, str):
            errors.append(f"{path.name}: missing detection.condition")
            continue
        unsupported = _validate_detection(detection)
        if unsupported:
            errors.append(f"{path.name}: {unsupported}")
            continue
        search_names = [k for k in detection if k != "condition"]
        if _parse_condition(condition, search_names) is None:
            errors.append(f"{path.name}: unsupported condition '{condition}'")
            continue
        rules.append(SigmaRule(
            title=str(data.get("title", path.stem)),
            rule_id=str(data.get("id", path.stem)),
            description=str(data.get("description", "")),
            level=str(data.get("level", "medium")).lower(),
            tags=[str(t) for t in data.get("tags", []) or []],
            detection=detection,
            condition=condition,
            source_file=path.name,
            status=str(data.get("status", "experimental")),
        ))
    return rules, errors


def run_sigma_rules(rules: list[SigmaRule], events: list[dict]) -> tuple[list[dict], list[str]]:
    """Evaluate loaded Sigma rules. One alert per matching event.

    Aggregation-style detections are out of scope for this subset; the
    built-in Python rules cover threshold/window logic.
    """
    alerts: list[dict] = []
    errors: list[str] = []
    for rule in rules:
        try:
            groups = _parse_condition(rule.condition, [k for k in rule.detection if k != "condition"])
            if groups is None:
                errors.append(f"{rule.source_file}: condition could not be compiled")
                continue
            severity = _LEVEL_TO_SEVERITY.get(rule.level, "medium")
            risk = _LEVEL_TO_RISK.get(severity, 55.0)
            mitre = techniques_from_sigma_tags(rule.tags)
            for i, event in enumerate(events):
                search_results = {
                    name: _eval_search(search, event)
                    for name, search in rule.detection.items()
                    if name != "condition"
                }
                matched = any(
                    all(
                        (not search_results.get(lit[1:], False)) if lit.startswith("!")
                        else search_results.get(lit, False)
                        for lit in group
                    )
                    for group in groups
                )
                if not matched:
                    continue
                db_id = event.get("_db_id")
                alerts.append({
                    "rule_id": f"SIGMA:{rule.rule_id}",
                    "rule_name": rule.title,
                    "severity": severity,
                    "risk_score": risk,
                    "confidence": "medium",
                    "description": (
                        f"Sigma rule '{rule.title}' matched ({rule.description or 'no description'}). "
                        f"Rule status: {rule.status}. Verify context before acting."
                    ),
                    "evidence": [
                        f"Sigma rule file: {rule.source_file}",
                        f"Event type: {event.get('event_type', '')}",
                        f"Timestamp: {event.get('timestamp', 'N/A')}",
                        f"Source: {event.get('source_ip') or 'unknown'}",
                        f"Description (truncated): {str(event.get('description', ''))[:200]}",
                    ],
                    "event_ids": [i],
                    "event_db_ids": [int(db_id)] if isinstance(db_id, int) else [],
                    "investigation_steps": [
                        "Review the matched event in full",
                        "Confirm whether the activity is authorized",
                        "Correlate with surrounding events and other alerts",
                    ],
                    "mitre": mitre,
                    "first_seen": str(event.get("timestamp", "")),
                    "last_seen": str(event.get("timestamp", "")),
                    "source": str(event.get("source_ip") or event.get("username") or "unknown"),
                    "rule_source": "sigma",
                })
        except Exception as exc:
            logger.exception("Sigma rule %s failed", rule.title)
            errors.append(f"{rule.source_file}: evaluation error ({type(exc).__name__})")
    return alerts, errors
