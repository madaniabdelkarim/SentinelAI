# SentinelAI — Architecture

## Layering

```
app.py                      Entry point: page config, theme, sidebar, router
src/
  config.py                 Configuration (defaults + env + config.local.json)
  timeutil.py               Shared timestamp parsing
  ui/
    theme.py                Carbon-inspired dark theme + severity badges
    context.py              AppContext wiring + workspace helpers
    common.py               AI consent, enrichment display helpers
    pages/                  One module per page (presentation only)
      overview.py           SOC Overview
      events.py             Event Explorer (import + browse)
      detections.py         Detection Center
      incidents.py          Incident Investigation
      ai_analyst.py         AI Analyst
      reports.py            Reports
      settings.py           Settings & Configuration
  analysis/
    log_parser.py           Parse/validate/normalize JSON & CSV logs
    report_generator.py     Markdown reports + CSV exports (deterministic)
  detection/
    rules.py                Built-in detection rules (SA-0001..SA-0012)
    sigma.py                Sigma-subset loader/evaluator
    mitre.py                Verified MITRE ATT&CK mapping
  ai/
    qwen_client.py          Qwen/OpenAI-compatible analyst + fallback
  intel/
    providers.py            Local/mock/VirusTotal/AbuseIPDB enrichment
  database/
    models.py               SQLite persistence (schema v2, migrations)
rules/sigma/                Original Sigma-format detection rules
data/sample_logs/           Synthetic demonstration logs
data/threat_intel/          Offline indicator file (synthetic entries)
tests/                      pytest suite (incl. Streamlit AppTest UI smoke)
```

**Dependency direction:** UI → context → (config, parser, detection, AI, intel, DB, reports). Detection and AI never import UI. The database is the source of truth; `st.session_state` holds only view state (filters, pagination, consent), never authoritative records. This fixes the v1 inconsistency where a browser refresh orphaned DB rows.

## Data flow

1. **Import** (`events.py` → `context.import_events`): file → `parse_log_file` (validation/normalization) → `SentinelDB.insert_events` (each event annotated with its DB id `_db_id`) → `run_detections` (built-in + Sigma rules) → `SentinelDB.insert_alert` (alerts store `event_db_ids`, MITRE, confidence, steps).
2. **Investigation**: Detection Center reads alerts from the DB; "Create incident" links the alert's DB id. Incident pages resolve related events through stable DB ids.
3. **AI analysis**: evidence block built from rule outputs + event excerpts → delimited/sanitized prompt → schema-validated JSON → rendered with provenance banner. Invalid/failed calls fall back to deterministic analysis.
4. **Reporting**: deterministic skeleton (summary, MITRE table, alerts, timeline, notes, audit) + optional labeled AI section.

## Database schema (v2)

SQLite, WAL journaling, parameterized SQL, transactional writes with rollback. Schema version stored in `meta`; forward migrations add missing columns via `ALTER TABLE` (v1 databases upgrade in place, tested).

### `meta`
| Column | Type | Notes |
|---|---|---|
| key | TEXT PK | `schema_version`, `active_session` |
| value | TEXT | |

### `events`
| Column | Type | Notes |
|---|---|---|
| id | INTEGER PK | referenced by alerts (`event_db_ids`) |
| timestamp | TEXT NOT NULL | ISO 8601, validated at parse time |
| source_ip / destination_ip | TEXT | validated IP or hostname |
| destination_port | INTEGER | nullable, normalized |
| username | TEXT | |
| event_type | TEXT NOT NULL | |
| severity | TEXT | low/medium/high/critical/info |
| description | TEXT | capped at 2000 chars |
| raw_data | TEXT | original row as JSON |
| imported_at | TEXT | UTC, used by retention purge |
| session_id | TEXT | workspace isolation |

Indexes: `session_id`, `timestamp`.

### `alerts`
| Column | Type | Notes |
|---|---|---|
| id | INTEGER PK | |
| rule_id | TEXT | `SA-xxxx` or `SIGMA:<uuid>` |
| rule_name | TEXT NOT NULL | |
| severity / risk_score / confidence | TEXT / REAL / TEXT | confidence: low/medium/high |
| evidence | TEXT (JSON list) | supporting data points |
| description | TEXT | |
| event_ids | TEXT (JSON list) | indices into the analyzed batch |
| event_db_ids | TEXT (JSON list) | **stable** references to `events.id` |
| investigation_steps | TEXT (JSON list) | persisted (missing in v1) |
| mitre | TEXT (JSON list) | technique dicts |
| first_seen / last_seen / source | TEXT | |
| created_at / session_id | TEXT | |

### `incidents`
| Column | Type | Notes |
|---|---|---|
| id | INTEGER PK | |
| title | TEXT NOT NULL | validated non-empty |
| severity | TEXT | validated against allowed set |
| status | TEXT | open / investigating / contained / closed (validated) |
| priority | TEXT | p1..p4 (validated) |
| owner | TEXT | incident ownership |
| description / ai_analysis | TEXT | AI analysis stored with provenance banner |
| alert_ids | TEXT (JSON list) | links to `alerts.id` |
| investigation_steps | TEXT (JSON list) | |
| created_at / updated_at / session_id | TEXT | |

### `incident_notes`
| Column | Type |
|---|---|
| id | INTEGER PK |
| incident_id | INTEGER |
| author | TEXT |
| note | TEXT (≤5000 chars) |
| created_at | TEXT |

### `incident_audit` (append-only)
| Column | Type | Notes |
|---|---|---|
| id | INTEGER PK | |
| incident_id | INTEGER | |
| action | TEXT | created / updated / note_added / alerts_linked |
| detail | TEXT | |
| actor | TEXT | analyst name from settings |
| created_at | TEXT | |

## Configuration precedence

defaults (dataclasses) → environment variables (`.env`) → `config.local.json` (Settings page). Secrets are environment-only properties and are never serialized.

## Retention & deletion

`purge_old_data(days)` deletes events/alerts older than the window; incidents only when **closed** and older. `clear_session` removes a whole workspace including notes/audit. Both are explicit, confirmed actions in Settings.

## Deliberate non-abstractions

No ORM, no plugin framework, no message bus: SQLite + plain functions + dataclasses are sufficient for a single-workstation educational tool and keep the code auditable.