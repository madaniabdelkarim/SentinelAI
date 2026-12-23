# SentinelAI — AI Governance

**Status: educational implementation of engineering safeguards. This document does not claim EU AI Act compliance or any certification.**

## System classification (self-assessment, non-legal)

SentinelAI is a student research project: a local, single-user analysis assistant over synthetic or user-provided security logs. It is not placed on the market as a product, not used for law-enforcement or biometric purposes, and makes no autonomous decisions affecting persons. Under the EU AI Act's risk-based approach (Regulation (EU) 2024/1689), a tool like this would need a proper contextual assessment before any real deployment; nothing in this repository constitutes that assessment.

## Safeguards implemented (engineering, not legal conclusions)

| Concern | Implementation |
|---|---|
| Transparency | UI discloses AI provider, model, and exactly what data is transmitted; every AI output carries a provenance banner distinguishing it from deterministic rule results |
| Human oversight | AI is advisory only; all state changes, containment decisions and deletions require explicit human action; containment advice is labeled "requires human approval" |
| Output quality / hallucination control | Evidence-only prompting; structured JSON output with schema validation; invalid output discarded in favor of deterministic analysis; hypotheses labeled unverified with explicit confidence and uncertainty |
| Robustness against manipulation | Prompt-injection defenses (untrusted-evidence delimiting, sanitization, system/evidence separation, output validation); tested with adversarial inputs |
| Data minimization | Truncated excerpts (≤15 events, ≤10 alerts, 500 chars/field); synthetic demo data by default; no default collection of real personal data |
| Logging & traceability | Metadata-only AI call logs (provider, model, outcome, latency); incident audit history; no prompts/secrets logged |
| Secret management | Environment-only API keys; never serialized, displayed or logged |
| Graceful degradation | Full functionality without AI via deterministic fallback |

## Prohibited behaviors (by construction)

- The AI never invents attacker identity, intent, location or actions (system prompt + output structure + labeling).
- The AI never executes anything; no code path connects model output to system actions.
- The AI never receives API credentials.
- No automated decision-making with legal or similarly significant effects on individuals exists in this project.

## Limitations and honest caveats

- Schema validation cannot guarantee semantic truth; a valid JSON hypothesis can still be wrong. Human verification is mandatory by design.
- The deterministic fallback is only as good as the detection rules and available telemetry.
- No formal conformity assessment, risk management system, or technical documentation in the sense of the AI Act exists here; this is a portfolio project.
- If this code were ever reused in a real product, a full AI Act applicability analysis, GDPR assessment and security review would be required first.

## References

- EU AI Act — Regulation (EU) 2024/1689: https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32024R1689
- See `docs/LEGAL_REFERENCES.md` for the full reference list and reading notes.