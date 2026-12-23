# SentinelAI — Detection Engine

## Principles

1. **Evidence-backed**: every alert references the actual supporting events (`event_ids` + stable `event_db_ids`), with timestamps and source identifiers.
2. **Configurable**: thresholds and time windows come from `DetectionConfig` (Settings page / env / `config.local.json`).
3. **Calibrated**: each alert carries a `confidence` (low/medium/high) and honest wording — "consistent with", not "is".
4. **No false certainty**: a port number, a keyword or a volume burst is never presented as proof of malicious activity.
5. **Failures are logged, never faked**: a crashing rule is logged via `logging`; it does not emit a fake alert (v1 bug).

## Time-window analysis

Rules sort events by parsed timestamp and use a sliding-window ("densest window") algorithm: the maximum number of qualifying events within any window of the configured width. Events with unparseable timestamps are excluded from window analysis and the exclusion is stated in the evidence. Timestamps are validated at parse time, so this is rare with conforming input.

## Built-in rules

| Rule ID | Name | Logic (defaults) | MITRE |
|---|---|---|---|
| SA-0001 | Brute-Force Login Detection | ≥5 failed auths (incl. lockouts) from one IP within 10 min; severity scales at 10/15; per-account correlation | T1110, T1110.001 |
| SA-0002 | Password Spraying Pattern | one IP, ≥3 distinct accounts with ≥2 failures each | T1110.003 |
| SA-0003 | Suspicious PowerShell Activity | word-boundary indicator regex; decodes `-EncodedCommand` (UTF-16LE Base64) and re-scans; decoded high-risk content → critical/high confidence | T1059.001 (+T1027, T1105 contextually) |
| SA-0004 | Success After Failures | ≥3 failures (lockouts count) then success for same account within 30 min | T1078, T1110.001 |
| SA-0005 | Multiple Source IPs | one account, ≥3 distinct source IPs of successful logins within 30 min | T1078 |
| SA-0006 | Off-Hours Successful Login | success between 22:00–06:00 (configurable, disableable); low severity, low confidence | T1078 |
| SA-0007 | Non-Standard Port Outbound | destination port in configurable watch list (4444, 5555, …); high severity, medium confidence — port ≠ proof | T1571 |
| SA-0008 | High Connection Volume | ≥20 outbound connections from one host within 10 min; severity rises with ≥5 unique destinations | T1046, T1071 |
| SA-0009 | Privilege Escalation Detected | explicit `privilege_escalation` telemetry | T1068 |
| SA-0010 | Suspicious Service Installation | `service_install` events; legitimate installs exist — verify binary | T1543.003 |
| SA-0011 | Admin Group / Privilege Change | `account_modified` with admin indicators (Domain Admins, Administrators, …) | T1098 |
| SA-0012 | Privileged Account Created | `account_created` with admin indicators | T1136.001 |

### False-positive fixes over v1

- Substring matching (`"bypass" in desc`, `"hidden" in desc`, …) flagged innocent deployment text like "bypass the cache" or "copy hidden files" — now word-boundary / context-aware regex.
- "Last seen" reported the 5th attempt instead of the actual last — now computed from the real window.
- `login_locked` reset the failure streak — now counted as a failure.
- The C2-port rule could never fire on the bundled demo (port only in prose) — sample data now carries `destination_port`, and the parser normalizes it.
- Off-hours detection was claimed in a docstring but unimplemented — now implemented (SA-0006).

## MITRE ATT&CK mapping

`src/detection/mitre.py` holds a closed table of technique IDs **verified to resolve on attack.mitre.org** at implementation time (2026-12-23; website era v20.1). IDs are stable across ATT&CK versions. The module refuses unknown IDs — nothing is invented. Each mapping includes technique name, tactic(s) and reference URL; sub-techniques use the `/techniques/TXXXX/YYY/` URL form.

A rule match means activity *consistent with* a technique, subject to analyst verification.

## Sigma-compatible support (documented subset)

`src/detection.sigma` implements a subset of the [Sigma rule specification](https://sigmahq.io/):

**Supported**
- YAML rules: `title`, `id`, `status`, `description`, `level`, `tags`, `logsource`, `detection`.
- Named searches as field maps; value lists (OR); modifiers `|contains`, `|startswith`, `|endswith`, `|re`, `|all`.
- Keyword lists (case-insensitive substring over description + raw payload).
- Conditions: `selection`, `X and Y`, `X or Y`, `X and not Y`, `1 of them`, `all of them`, `1 of <prefix>*`, `all of <prefix>*`.
- `attack.*` tags mapped to verified MITRE IDs (both `attack.t1059.001` and `attack.execution.t1059.001` forms).
- Field lookup checks normalized event fields **and** `raw_data` keys.

**Not supported (rejected at load time with an explicit error)**
- Aggregations (`|count`, `|sum`, …), `timeframe`, `near` conditions, correlation rules, Sigma pipelines, backend-specific field names, complex parenthesized conditions.

Threshold/window detections are covered by the built-in Python rules instead. The two shipped rules (`rules/sigma/`) are **original rules authored for this project** in Sigma syntax, not copies of community rules. `level` maps to severity (informational/low→low, medium→medium, high→high, critical→critical); one alert is emitted per matching event.

## Testing

`tests/test_detection_v2.py`, `tests/test_sigma.py`, `tests/test_mitre.py` cover windows, thresholds, calibration, decoding, correlation, Sigma conditions/modifiers/limitations, and mapping integrity. All are executed in CI.