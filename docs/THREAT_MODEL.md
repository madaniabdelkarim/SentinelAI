# SentinelAI — Threat Model

Educational threat model for a local, single-user SOC analysis tool. Method: lightweight STRIDE-style reasoning over the data flows (import → detect → store → AI/enrich → report).

## Assets

1. **Integrity of analysis** — alerts/incidents must reflect real evidence, not attacker-manipulated content.
2. **Confidentiality of logs** — uploaded logs may contain sensitive data.
3. **Secrets** — AI / threat-intel API keys.
4. **Availability** — the app must not crash or hang on hostile input.
5. **Audit trail** — incident history must be trustworthy.

## Trust boundaries

- **Untrusted:** uploaded log files, log field values (descriptions, usernames, IPs), Sigma rule files, external API responses, LLM output.
- **Trusted (local):** application code, configuration defaults, the local SQLite file (assumed protected by OS permissions).
- **Semi-trusted:** external AI / threat-intel providers (availability/reputation only; their output is labeled and never authoritative).

## Threats & mitigations

| # | Threat (STRIDE) | Vector | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Prompt injection (Tampering/Elevation) | Malicious instructions in log descriptions steer the LLM | Untrusted-evidence delimiting + sanitization; system/evidence separation; schema-validated output; invalid output → deterministic fallback; no execution of model output | A well-formed but false hypothesis can pass validation → labeled unverified, human approval required |
| T2 | Hallucinated attribution (Tampering) | Model invents attacker identity/intent/location | Evidence-only prompt; explicit prohibition; structured hypotheses/confidence; provenance banner | Semantic truth not guaranteed → human verification |
| T3 | Sensitive-data exfiltration (Info disclosure) | Logs/keys sent externally without consent | External calls opt-in + disclosed + consent checkbox; minimal truncated payloads; keys never in prompts/logs | User may still choose to send authorized-but-sensitive data |
| T4 | SQL injection (Tampering) | Crafted log values in queries | Parameterized SQL everywhere; enum validation | Low |
| T5 | DoS via large/malformed input (DoS) | Huge uploads, bad timestamps, invalid IPs | Size/row limits; timestamp/IP validation; field caps; graceful parse errors | Very large valid imports still consume memory |
| T6 | Secret leakage (Info disclosure) | Keys in code/config/logs | Env-only keys; never serialized/logged/displayed; `.env` gitignored | Operator must protect `.env` |
| T7 | False-certainty detection (Tampering of trust) | Overconfident alerts mislead analyst | Confidence levels; honest wording; reputation ≠ confirmation; evidence references | Analyst must still verify |
| T8 | External provider failure / rate limit (DoS) | API timeout, 429, bad key | Timeouts; graceful error/rate-limit verdicts; deterministic fallback; offline providers | External lookups may be unavailable |
| T9 | Audit-trail tampering (Repudiation) | Editing incident history | Append-only audit table; explicit actor attribution | Local DB writable by the OS user (single-user scope) |
| T10 | Malicious Sigma rule (Tampering) | Rule file with unsupported/unsafe constructs | Load-time validation; unsupported features rejected; rules never execute code | Operator should review rule files |

## Out of scope

- Multi-user authentication/RBAC, network attackers against a hosted deployment, OS-level compromise, and supply-chain attacks are out of scope for this local educational tool.
- This is not a penetration test or a formal security assessment.

## Security testing

Adversarial cases are covered in `tests/test_ai_security.py` (injection, hallucination-prone input, invalid output, timeouts, key-never-logged), `tests/test_parser_v2.py` (hostile input), `tests/test_intel.py` (provider failures/gating), and `tests/test_db_v2.py` (validation/migration).