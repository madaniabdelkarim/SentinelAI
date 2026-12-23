# SentinelAI — Initial Audit (pre-upgrade)

**Date:** 2026-12-23
**Audited commit:** `592376c` (`main`, clean working tree, remote `origin = github.com/madaniabdelkarim/SentinelAI`)
**Method:** Full read of every Python source file, tests, configuration, sample data and README. Baseline test run executed: **37 passed** (`python -m pytest tests/ -q`). No API keys or secrets were found in tracked files; `.env` is correctly gitignored and absent.

This audit verifies implementation, not README claims. Every finding below references real code.

---

## 1. What exists and works (must be preserved)

| Feature | Location | Verified behavior |
|---|---|---|
| JSON/CSV log parsing with field normalization | `src/analysis/log_parser.py` | Parses both bundled sample files; maps alias fields (`src_ip`, `user`, `time`…) |
| 5 detection rule families | `src/detection/rules.py` | Brute-force, PowerShell keywords, auth anomalies, outbound, privilege escalation — all fire on sample data |
| SQLite persistence (WAL, parameterized SQL, rollback) | `src/database/models.py` | Events, alerts, incidents; session isolation works |
| Incident lifecycle (open/investigating/contained/closed) | `app.py` + DB | Create, list, filter, status update |
| Qwen integration with deterministic fallback | `src/ai/qwen_client.py` | OpenAI-compatible client; fallbacks exist for all 4 analysis methods |
| Markdown incident report + CSV exports | `src/analysis/report_generator.py` | Works, tested |
| Dark-themed 6-page Streamlit UI | `app.py` | Dashboard, Log Import, Threat Detection, Incidents, AI Analyst, Reports |
| Test suite | `tests/test_sentinelai.py` | 37 tests, all passing at audit time |

## 2. Bugs (verified in code)

1. **Wrong "Last seen" evidence** — `rules.py:41`: `timestamps = [... for a in attempts[:5]]` then reports `timestamps[-1]` as "Last seen". With >5 attempts, "Last seen" is the 5th attempt, not the last.
2. **Substring keyword false positives** — `rules.py:96`: keywords are matched with `in` (substring), so innocent PowerShell descriptions such as "bypass the cache", "copy hidden files" or "start-process notepad" in a routine deployment script match `bypass` / `hidden` / `start-process` and raise a **high** alert. Short tokens like `iex` could also match inside longer identifiers. Word-boundary matching is required.
3. **Docstring/implementation mismatch** — `detect_unusual_auth` docstring claims off-hours login detection ("before 6 AM or after 10 PM"); **no such code exists**.
4. **`login_locked` resets the failure streak** — in `detect_unusual_auth`, `login_locked` falls into the `else` branch and zeroes `failure_streak`, so a lockout between failures and success hides the "success after failures" pattern.
5. **Dead code** — `HIGH_PORTS_RANGE` (`rules.py:217`) and `VALID_EVENT_TYPES` (`log_parser.py:13`) are defined but never used. `registry_mod` detection is mentioned in a docstring but not implemented.
6. **C2-port rule never fires on the bundled demo** — the rule reads `raw_data.destination_port`, but `data/sample_logs/security_events.json` only mentions port 4444 in prose descriptions. The advertised detection is untriggerable with shipped data.
7. **Rule crashes become fake alerts** — `run_all_rules` converts exceptions into `severity=low` "Rule Error" alert dicts, polluting alert data and exports instead of logging errors.
8. **AI errors persisted as analysis** — `_call_api` returns the string `"[AI Error: …]"`, which `app.py` stores into `incidents.ai_analysis` as if it were a real analysis.
9. **Session state / DB inconsistency** — `session_id` is regenerated on every browser refresh (`app.py:158`). After refresh, the dashboard shows 0 events/incidents while the DB still holds the old rows: orphaned records, inconsistent counts.
10. **Fragile alert→event references** — `alert.event_ids` are *list indices*, not DB ids. After a reload or re-import, "Related Events" points at the wrong rows. "Create Incident" uses the enumerate index as `alert_id`.
11. **Incident status auto-writes on widget change** — `app.py:617`: changing the selectbox immediately writes to the DB during render, with no explicit confirmation; a stray rerun can mutate records.
12. **Fake dashboard delta** — `col2.metric(..., delta=f"-{total_alerts}")` displays a meaningless negative delta.
13. **`investigation_steps` not persisted for alerts** — the alerts table has no such column; steps are lost on reload and missing from DB-backed reports.

## 3. Security weaknesses

| # | Finding | Location | Risk |
|---|---|---|---|
| S1 | **No prompt-injection defenses**: log descriptions are interpolated directly into prompts; no delimiter isolation, no untrusted-input instruction, no output validation | `qwen_client.py`, `app.py` custom query | Attacker-controlled log text can steer the LLM |
| S2 | **Prompt invites hallucination**: asks for "threat actor intent" — unknowable from logs | `qwen_client.py:94` | Fabricated attribution in a security tool |
| S3 | **No API timeout** on any OpenAI call; custom-query page builds a raw client inline, bypassing all error handling | `qwen_client.py`, `app.py:708` | Hung UI, unhandled exceptions |
| S4 | **No disclosure of external data transmission** before sending log excerpts to the Qwen API | UI | Privacy: users are not told what leaves the machine |
| S5 | **No input size limits** on uploads; no IP/timestamp validation (unparseable timestamps silently kept) | `log_parser.py`, upload page | DoS / garbage-in |
| S6 | **No retention/deletion controls**; data accumulates forever | DB + UI | GDPR-style minimization absent |
| S7 | **No validation of incident status/severity values** in `update_incident` (any string accepted) | `models.py:186` | Data integrity |
| S8 | Overconfident detection language: "known C2/malware port", "Immediately isolate the source host" as automatic advice | `rules.py` | False certainty; port ≠ malicious |
| S9 | No logging anywhere (no `logging` module usage); failures are silent or surfaced as fake alerts | all | No auditability |

**Positive:** parameterized SQL everywhere, `.env` gitignored, no hardcoded credentials, WAL + rollback transactions, fallback when AI unavailable.

## 4. Architecture weaknesses

- `app.py` is an 807-line monolith mixing presentation, business logic, DB calls and an inline OpenAI client.
- No configuration layer: all thresholds hardcoded (5/10/15 failures, 20 connections, port sets).
- No MITRE ATT&CK mapping, no rule IDs, no Sigma support, no threat-intel layer.
- No separation between detection results and AI explanations in stored data.
- No schema versioning/migration path; no indexes on `session_id`/`timestamp`.
- No CI, no linter, no type checking, no `pyproject.toml`.

## 5. Test gaps

Existing 37 tests cover parser/rules/DB/reports happy paths. Missing: AI fallback tests, API timeout/error tests, prompt-injection tests, invalid-AI-output tests, time-window tests (feature absent), input-validation hostile cases, DB migration tests, incident audit/notes tests, threat-intel tests, Sigma tests.

## 6. Documentation gaps

- README is 27 lines; Quick Start uses bare `pip` (fails on this machine — must be `python -m pip`); claims an MIT license badge but **no LICENSE file exists**.
- No architecture, detection-engine, AI, governance, privacy, threat-model or legal docs. No French user guide.
- Screenshot (`assets/dashboard.png`) shows v1 UI.

## 7. Upgrade plan (executed on branch `upgrade/soc-platform-v2`)

1. Config layer (`src/config.py`) with configurable thresholds, windows, retention, AI provider settings.
2. Detection engine v2: time windows, word-boundary matching, Base64 decoding, per-account correlation, password spraying, off-hours logins, admin-group changes, rule IDs, confidence levels, honest wording; errors logged, never fake alerts.
3. MITRE ATT&CK mapping (IDs verified against attack.mitre.org, v20.1 era) + Sigma-subset support with documented limitations.
4. DB v2: migrations, incident notes/audit/owner/priority, alert metadata persistence, DB-id event references, retention purge, stable workspace session.
5. AI layer v2: timeouts, structured+validated output (evidence/observations/hypotheses/confidence/steps/containment), injection defenses, metadata-only logging, explicit transmission disclosure, deterministic fallback preserved.
6. Threat-intel layer: offline local indicators, labeled mock provider, optional VirusTotal/AbuseIPDB (opt-in, key-gated, rate-limit aware).
7. UI v2: Carbon-inspired dark SOC theme, 7 pages (Overview, Event Explorer, Detection Center, Incidents, AI Analyst, Reports, Settings), severity never color-alone.
8. Tests (expanded suite), Ruff, mypy (practical scope), GitHub Actions CI.
9. Full documentation set incl. French guides and `LEARN_SENTINELAI_FR.md`.

**Honesty note:** this is an educational project. Nothing here constitutes GDPR/AI-Act compliance certification, and synthetic-data results are not representative of production performance.