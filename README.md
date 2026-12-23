# SentinelAI — AI-Assisted SOC Investigation Platform

![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-App-FF4B4B?logo=streamlit)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-mapped-red)
![License](https://img.shields.io/badge/License-MIT-green)

SentinelAI is an **educational** Security Operations Center (SOC) investigation and security-analytics platform. It ingests security logs, runs explainable detection rules mapped to **MITRE ATT&CK**, manages incidents through their lifecycle, enriches indicators with optional threat intelligence, and uses **Qwen AI** (with a deterministic fallback) to explain evidence — always separating verified facts from hypotheses.

> **Scope and honesty.** This is a student research/portfolio project, **not** a certified production SIEM. It ships with **synthetic** demonstration data. Detection results are hypotheses to verify, not confirmed findings. Nothing here constitutes GDPR or EU AI Act compliance certification — see [Legal & data references](#legal--data-references).

---

## Screenshots

| SOC Overview | Detection Center |
|---|---|
| ![SOC Overview](assets/soc_overview.png) | ![Detection Center](assets/detection_center.png) |

| Incident Investigation | AI Analyst |
|---|---|
| ![Incident Investigation](assets/incidents.png) | ![AI Analyst](assets/ai_analyst.png) |

---

## Real capabilities (implemented and tested)

- **Log ingestion** — JSON/CSV with field-alias normalization, timestamp/IP validation, size and row limits.
- **Detection engine** — 12 configurable, explainable rules across 6 families:
  brute-force (time-windowed), password spraying, suspicious PowerShell (word-boundary matching + Base64 `-EncodedCommand` decoding), authentication anomalies (success-after-failures, multi-IP, off-hours), suspicious outbound (non-standard ports, volume bursts), and privilege/account changes.
- **Sigma-compatible rules** — a documented subset of the Sigma specification, with two original rules shipped in `rules/sigma/`.
- **MITRE ATT&CK mapping** — every alert carries verified technique IDs, names, tactics and reference URLs (source: attack.mitre.org).
- **Incident management** — create from alerts, lifecycle states, severity/priority/owner, analyst notes, append-only audit history, investigation timeline, evidence references, exportable Markdown report.
- **AI SOC analyst (Qwen)** — evidence-only analysis with structured, schema-validated output separating verified evidence / observations / hypotheses / confidence / investigation / containment. Prompt-injection defenses, timeouts, metadata-only logging, explicit transmission disclosure, and a deterministic fallback when AI is unavailable.
- **Threat intelligence** — modular enrichment: offline local indicators, a labeled mock provider, and optional VirusTotal / AbuseIPDB (opt-in, key-gated, rate-limit aware). Reputation is never presented as confirmed malicious activity.
- **Reporting** — Markdown investigation reports and CSV exports.
- **Professional SOC UI** — a Carbon-inspired dark theme, 7 pages, accessible severity indicators (label + symbol, never color alone).
- **Quality** — 182 tests (unit, detection, database, AI-security, threat-intel, integration, UI smoke), Ruff lint, mypy type checking, GitHub Actions CI.

## Architecture

```mermaid
flowchart TD
    UI["Presentation<br/>Streamlit pages (src/ui)"] --> CTX["App context<br/>(src/ui/context.py)"]
    CTX --> CFG["Configuration<br/>(src/config.py)"]
    CTX --> PARSER["Log parser / validator<br/>(src/analysis/log_parser.py)"]
    CTX --> DET["Detection engine<br/>(src/detection/rules.py + sigma.py)"]
    CTX --> AI["AI analyst<br/>(src/ai/qwen_client.py)"]
    CTX --> INTEL["Threat intel<br/>(src/intel/providers.py)"]
    CTX --> DB["SQLite persistence<br/>(src/database/models.py)"]
    CTX --> REPORT["Report generator<br/>(src/analysis/report_generator.py)"]
    DET --> MITRE["MITRE ATT&CK mapping<br/>(src/detection/mitre.py)"]
    AI -->|opt-in, disclosed| QWEN["Qwen API<br/>(OpenAI-compatible)"]
    INTEL -->|opt-in, key-gated| VT["VirusTotal / AbuseIPDB"]
    DB --> SQLITE[("data/sentinelai.db")]
```

Presentation, business logic, detection, AI, persistence, configuration and reporting are separated. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and database schema.

## Quick start (Windows PowerShell)

```powershell
git clone https://github.com/madaniabdelkarim/SentinelAI.git
cd SentinelAI

# Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install runtime dependencies
python -m pip install -r requirements.txt

# (Optional) enable Qwen AI — the app works fully without it
Copy-Item .env.example .env
# Edit .env and set QWEN_API_KEY

# Run the application
python -m streamlit run app.py
```

Then open http://localhost:8501, go to **Event Explorer → Import**, and load the synthetic sample data.

> Use `python -m pip` / `python -m streamlit` (not bare `pip`/`streamlit`) so the correct interpreter is used, especially on Windows.

### Linux / macOS

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

## Configuration

- **Secrets** live only in `.env` (gitignored). Copy `.env.example` and set `QWEN_API_KEY`. No credentials are hardcoded, logged, or written to config files.
- **Non-secret settings** (detection thresholds, time windows, retention, AI model/timeout, threat-intel toggles) are editable in the **Settings** page and persisted to `config.local.json` (gitignored). Environment variables also override defaults — see `.env.example`.
- **AI provider** is configurable: Qwen by default, or any OpenAI-compatible endpoint via `AI_PROVIDER` / `AI_MODEL` / `AI_BASE_URL`.

## Demo data

`data/sample_logs/` contains **synthetic** logs (documentation-range IPs only):
- `security_events.json` — a mixed day with a brute-force chain, encoded PowerShell, C2-port connections and a privilege-escalation attempt.
- `attack_chain.json` — password spraying, off-hours login, admin-group change, a decoded download cradle, an outbound burst, and a prompt-injection attempt embedded in log text.
- `normal_activity.csv` — benign baseline activity.

Loading them triggers real alerts so the demo is non-trivial. **Results from synthetic data are not representative of real-world performance.**

## Usage

1. **Event Explorer** — import sample data or upload JSON/CSV; browse, filter, inspect raw events.
2. **Detection Center** — review alerts with evidence, MITRE mapping and confidence; create incidents; optionally enrich IPs or run AI analysis (with explicit consent).
3. **Incident Investigation** — manage lifecycle, add notes, view the timeline and audit history, run AI analysis.
4. **AI Analyst** — activity summaries, per-alert analysis, and custom questions answered from evidence only.
5. **Reports** — export Markdown investigation reports and CSV files.
6. **Settings** — tune thresholds, AI, threat intel, retention; purge or clear data.

A beginner-friendly French walkthrough is in [`docs/USER_GUIDE_FR.md`](docs/USER_GUIDE_FR.md), and a deep teaching guide is in [`LEARN_SENTINELAI_FR.md`](LEARN_SENTINELAI_FR.md).

## Testing & quality

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v        # full suite
python -m ruff check .             # lint
python -m mypy                     # type checking (core modules)
```

The suite includes detection-rule tests, database/migration tests, AI fallback and prompt-injection tests, threat-intel API-error tests, input-validation tests, and Streamlit UI smoke tests that exercise the real import → detect → incident workflow. CI runs Ruff, mypy and pytest on Python 3.11 and 3.12 (`.github/workflows/ci.yml`).

## Security & privacy

- Parameterized SQL, transactional writes, schema migrations, input validation and size limits.
- AI prompt-injection defenses: untrusted-evidence delimiting, system/evidence separation, schema-validated output, no execution of model output, human approval for containment.
- Data minimization, synthetic demo data, configurable retention and deletion, explicit AI/threat-intel transmission disclosure, secure secret management.
- See [`docs/PRIVACY_AND_SECURITY.md`](docs/PRIVACY_AND_SECURITY.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/AI_GOVERNANCE.md`](docs/AI_GOVERNANCE.md).

## Limitations

- Educational tool, not a production SIEM; no real-time ingestion, clustering or horizontal scaling.
- Sigma support is a documented **subset** (no aggregations/timeframe/correlation) — see [`docs/DETECTION_ENGINE.md`](docs/DETECTION_ENGINE.md).
- Detection relies on the telemetry present in the logs; it cannot detect what is not logged.
- AI analysis requires a Qwen (or compatible) API key; without it, a deterministic fallback is used. External AI/threat-intel code paths are implemented but not exercised against live services in CI (no credentials).
- Synthetic-data results do not demonstrate production efficacy.

## Future improvements

- Real-time log streaming and a proper backend API.
- Full Sigma backend integration (pySigma) and correlation rules.
- Authentication/RBAC and multi-analyst workspaces.
- Baseline-driven anomaly detection and alert deduplication/tuning.
- PostgreSQL option and richer report formats (PDF/HTML).

## Technology stack

Python 3.11+ · Streamlit · SQLite (WAL) · Plotly · pandas · Qwen (OpenAI-compatible API) · PyYAML · requests · pytest · Ruff · mypy · GitHub Actions.

## Documentation

- [`docs/INITIAL_AUDIT.md`](docs/INITIAL_AUDIT.md) — pre-upgrade audit
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design + database schema
- [`docs/DETECTION_ENGINE.md`](docs/DETECTION_ENGINE.md) — rules, Sigma subset, MITRE mapping
- [`docs/AI_ANALYST.md`](docs/AI_ANALYST.md) — AI design and safety
- [`docs/AI_GOVERNANCE.md`](docs/AI_GOVERNANCE.md) · [`docs/PRIVACY_AND_SECURITY.md`](docs/PRIVACY_AND_SECURITY.md) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · [`docs/LEGAL_REFERENCES.md`](docs/LEGAL_REFERENCES.md)
- [`docs/USER_GUIDE_FR.md`](docs/USER_GUIDE_FR.md) — guide utilisateur (FR)
- [`LEARN_SENTINELAI_FR.md`](LEARN_SENTINELAI_FR.md) — apprendre le projet en profondeur (FR)

## Legal & data references

Primary sources (see [`docs/LEGAL_REFERENCES.md`](docs/LEGAL_REFERENCES.md) for details):
- **EU AI Act** — Regulation (EU) 2024/1689: https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32024R1689
- **GDPR** — Regulation (EU) 2016/679: https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32016R0679
- **MITRE ATT&CK** — https://attack.mitre.org/
- **Sigma** — https://sigmahq.io/

This project implements relevant engineering safeguards as an educational exercise. It does **not** claim legal compliance or certification. Sample data is synthetic; no real personal data is collected by default.

## License

MIT — see [`LICENSE`](LICENSE).