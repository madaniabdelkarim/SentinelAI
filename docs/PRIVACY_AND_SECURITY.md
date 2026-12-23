# SentinelAI — Privacy & Security

**Status: educational implementation of relevant engineering safeguards. This is NOT a GDPR compliance certification or a security audit report.**

## Data minimization

- **Synthetic by default.** All bundled logs and local threat indicators are synthetic, using documentation IP ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). No real personal data is collected by default.
- **Local processing.** Parsing, detection, storage and reporting run entirely on the local machine.
- **Bounded inputs.** Uploads are limited (5 MB / 20,000 events per import); fields are length-capped; timestamps/IPs validated.
- **Minimal AI payloads.** Only truncated excerpts (≤15 events, ≤10 alerts, 500 chars/field) are sent, and only after explicit consent.

## Retention & deletion

- Configurable retention window (default 30 days) in Settings.
- On-demand purge removes old events/alerts; incidents only when **closed** and old.
- Explicit "clear workspace" deletes all events, alerts, incidents, notes and audit rows for the workspace.
- Both actions require a confirmation checkbox.

## External transmission (explicit and opt-in)

| Channel | Default | Trigger | What is sent |
|---|---|---|---|
| Qwen / AI provider | off (no key) | user clicks + consent checkbox | truncated event/alert excerpts |
| VirusTotal / AbuseIPDB | off | Settings opt-in + API key + user click | the single queried IP address |
| Local / mock threat intel | on (local) | user click | nothing leaves the machine |

The UI states what will be sent before it is sent. Real personal or confidential logs must not be sent to external services without authorization.

## Secure secret management

- API keys live only in `.env` (gitignored) or the environment.
- Keys are never hardcoded, displayed, written to `config.local.json`, included in prompts, or logged.
- `.env.example` contains placeholders only.

## Application security controls

- **SQL injection:** parameterized queries everywhere; no string-built SQL with user values.
- **Transactions:** WAL journaling; commit/rollback context manager.
- **Input validation:** timestamp/IP validation, severity/status/priority enums, size limits, field caps.
- **XSS in UI:** Streamlit escapes text by default; custom HTML badges escape user-derived strings via `html.escape`.
- **Prompt injection:** see `docs/AI_ANALYST.md` and `docs/THREAT_MODEL.md`.
- **No execution of untrusted content:** log text and AI output are never executed.
- **Auditability:** append-only incident audit history; metadata-only AI logs.

## Responsible use

This tool is for defensive security education and authorized analysis only. Do not use it to process data you are not authorized to handle, and do not treat its outputs as confirmed findings.

## References

- GDPR — Regulation (EU) 2016/679: https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32016R0679
- See `docs/LEGAL_REFERENCES.md`.