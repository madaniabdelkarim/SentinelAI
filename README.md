# ðŸ›¡ï¸ SentinelAI â€” AI-Assisted SOC Analysis Platform

![Dashboard Preview](assets/dashboard.png)


> A professional cybersecurity SOC dashboard that analyzes security logs, detects suspicious activities, calculates risk scores, and uses Qwen AI to explain incidents.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-red)
![License](https://img.shields.io/badge/License-MIT-green)

---

## ðŸ“‹ Project Overview

![Dashboard Preview](assets/dashboard.png)


SentinelAI is a lightweight, AI-powered Security Operations Center (SOC) analysis platform designed for security analysts who need to:

- **Import and analyze** security logs (JSON/CSV)
- **Detect threats** using explainable Python-based detection rules
- **Track incidents** with full lifecycle management
- **Leverage AI** (Qwen) for incident explanation and investigation guidance
- **Generate reports** for documentation and compliance

Built for systems with **8GB RAM and no GPU** â€” uses API-based AI instead of local models.

---

## ðŸ—ï¸ Architecture

![Dashboard Preview](assets/dashboard.png)


```mermaid
graph TB
    subgraph Frontend
        A[Streamlit Dashboard<br/>Dark SOC Theme]
    end

    subgraph Backend
        B[Log Parser<br/>JSON/CSV Validation]
        C[Detection Engine<br/>5 Rule-Based Detectors]
        D[Incident Manager<br/>SQLite Persistence]
        E[Report Generator<br/>Markdown/CSV Export]
    end

    subgraph AI Layer
        F[Qwen AI Analyst<br/>OpenAI-Compatible API]
    end

    subgraph Data
        G[(SQLite Database)]
        H[Sample Security Logs]
    end

    A --> B
    A --> C
    A --> D
    A --> E
    B --> G
    C --> G
    D --> G
    C --> F
    D --> F
    E --> F
    H --> B
```

---

## âœ¨ Features

![Dashboard Preview](assets/dashboard.png)


### A. Security Log Analyzer

![Dashboard Preview](assets/dashboard.png)

- Import JSON and CSV log files
- Automatic field normalization (handles multiple field name conventions)
- Timestamp parsing across multiple formats
- Severity normalization
- File validation with detailed error reporting

### B. Threat Detection Engine

![Dashboard Preview](assets/dashboard.png)

Five explainable detection rules:

| Rule | Description | Severity Range |
|------|-------------|----------------|
| **Brute-Force Login** | Multiple failed logins from same IP | Medium â†’ Critical |
| **Suspicious PowerShell** | Encoded commands, download cradles, attack tools | High â†’ Critical |
| **Unusual Auth Patterns** | Success after failures, multi-IP logins | Medium â†’ High |
| **Suspicious Outbound** | C2 ports, high-volume connections | Medium â†’ Critical |
| **Privilege Escalation** | Escalation events, suspicious service installs | High â†’ Critical |

Each alert includes:
- Detection rule name
- Supporting evidence (from actual data only)
- Severity classification
- Risk score (0â€“100)
- Recommended investigation steps

### C. Incident Management

![Dashboard Preview](assets/dashboard.png)

- Create and track incidents with full lifecycle
- Filter by severity and status (open â†’ investigating â†’ contained â†’ closed)
- SQLite persistence across sessions
- Investigation step tracking

### D. Qwen AI Security Analyst

![Dashboard Preview](assets/dashboard.png)

- Explain incidents using actual event evidence
- Summarize suspicious activity patterns
- Suggest detailed investigation steps
- Generate comprehensive incident reports
- Custom security queries
- **Graceful degradation**: works without API key (rule-based fallbacks)
- **Never invents evidence** â€” analyzes only what's provided

### E. Professional Dashboard

![Dashboard Preview](assets/dashboard.png)

- Dark SOC-themed interface
- KPI metrics (events, alerts, critical incidents)
- Severity distribution chart
- Event timeline visualization
- Recent security events table
- Top alerts with risk scores

### F. Reporting

![Dashboard Preview](assets/dashboard.png)

- Downloadable Markdown incident reports
- CSV export for alerts
- CSV export for events
- AI-enhanced reports when Qwen is configured

---

## ðŸš€ Installation

![Dashboard Preview](assets/dashboard.png)


### Prerequisites

![Dashboard Preview](assets/dashboard.png)

- Python 3.11+
- 4GB+ RAM (8GB recommended)
- No GPU required

### Quick Start

![Dashboard Preview](assets/dashboard.png)


```bash
# 1. Clone the repository

![Dashboard Preview](assets/dashboard.png)

git clone https://github.com/YOUR_USERNAME/SentinelAI.git
cd SentinelAI

# 2. Create virtual environment

![Dashboard Preview](assets/dashboard.png)

python -m venv venv

# Activate on Windows:

![Dashboard Preview](assets/dashboard.png)

venv\Scripts\activate
# Activate on macOS/Linux:

![Dashboard Preview](assets/dashboard.png)

source venv/bin/activate

# 3. Install dependencies

![Dashboard Preview](assets/dashboard.png)

pip install -r requirements.txt

# 4. Configure environment (optional â€” for AI features)

![Dashboard Preview](assets/dashboard.png)

cp .env.example .env
# Edit .env and add your Qwen API key

![Dashboard Preview](assets/dashboard.png)


# 5. Run the application

![Dashboard Preview](assets/dashboard.png)

streamlit run app.py
```

The dashboard opens at **http://localhost:8501**

---

## âš™ï¸ Configuration

![Dashboard Preview](assets/dashboard.png)


### Environment Variables

![Dashboard Preview](assets/dashboard.png)


Create a `.env` file (or copy from `.env.example`):

```env
# Qwen API Configuration

![Dashboard Preview](assets/dashboard.png)

QWEN_API_KEY=your_qwen_api_key_here
QWEN_MODEL=qwen-plus
QWEN_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
```

| Variable | Description | Required |
|----------|-------------|----------|
| `QWEN_API_KEY` | Your Qwen/DashScope API key | No* |
| `QWEN_MODEL` | Model to use (default: qwen-plus) | No |
| `QWEN_BASE_URL` | API base URL | No |

*\*The application works fully without AI â€” detection rules, dashboards, and reports all function without an API key.*

### Getting a Qwen API Key

![Dashboard Preview](assets/dashboard.png)


1. Visit [Alibaba Cloud DashScope](https://dashscope.console.aliyun.com/)
2. Create an account and generate an API key
3. Add it to your `.env` file

---

## ðŸ“¸ Screenshots

![Dashboard Preview](assets/dashboard.png)


### Dashboard

![Dashboard Preview](assets/dashboard.png)

> *Dark-themed SOC dashboard with KPIs, severity distribution, and event timeline*

### Threat Detection

![Dashboard Preview](assets/dashboard.png)

> *Explainable alerts with evidence, risk scores, and investigation steps*

### Incident Management

![Dashboard Preview](assets/dashboard.png)

> *Full incident lifecycle tracking with status updates*

### AI Analysis

![Dashboard Preview](assets/dashboard.png)

> *Qwen-powered incident explanation and investigation guidance*

---

## ðŸ“– Sample Use Case

![Dashboard Preview](assets/dashboard.png)


### Scenario: Detecting a Brute-Force Attack

![Dashboard Preview](assets/dashboard.png)


1. **Load Data**: Click "Load Sample Data" to import synthetic security logs
2. **View Dashboard**: See 35 events with multiple alerts highlighted
3. **Review Alerts**: The brute-force detector flags 6 failed logins from `192.168.1.105`
4. **Investigate**: Each alert shows evidence, risk score (60-95), and investigation steps
5. **Create Incident**: Click "Create Incident" to track the brute-force attack
6. **AI Analysis**: With Qwen configured, get AI-powered explanation and recommendations
7. **Export Report**: Download a Markdown incident report for documentation

---

## ðŸ§ª Testing

![Dashboard Preview](assets/dashboard.png)


```bash
# Run all tests

![Dashboard Preview](assets/dashboard.png)

pytest tests/ -v

# Run with coverage

![Dashboard Preview](assets/dashboard.png)

pytest tests/ --cov=src --cov-report=term-missing

# Run specific test class

![Dashboard Preview](assets/dashboard.png)

pytest tests/test_sentinelai.py::TestDetectionRules -v
```

### Test Coverage

![Dashboard Preview](assets/dashboard.png)

- **Log Parser**: JSON/CSV parsing, field normalization, validation
- **Detection Rules**: All 5 rules with positive/negative cases
- **Database**: CRUD operations, session isolation
- **Reports**: Markdown generation, CSV export
- **Integration**: Full pipeline from parse â†’ detect â†’ store â†’ report

---

## ðŸ“ Project Structure

![Dashboard Preview](assets/dashboard.png)


```
SentinelAI/
â”œâ”€â”€ app.py                      # Main Streamlit application

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ requirements.txt            # Python dependencies

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ .env.example               # Environment template

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ .gitignore                 # Git ignore rules

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ README.md                  # This file

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ src/
â”‚   â”œâ”€â”€ __init__.py
â”‚   â”œâ”€â”€ detection/
â”‚   â”‚   â”œâ”€â”€ __init__.py
â”‚   â”‚   â””â”€â”€ rules.py           # 5 threat detection rules

![Dashboard Preview](assets/dashboard.png)

â”‚   â”œâ”€â”€ analysis/
â”‚   â”‚   â”œâ”€â”€ __init__.py
â”‚   â”‚   â”œâ”€â”€ log_parser.py      # JSON/CSV log parsing

![Dashboard Preview](assets/dashboard.png)

â”‚   â”‚   â””â”€â”€ report_generator.py # Report & CSV export

![Dashboard Preview](assets/dashboard.png)

â”‚   â”œâ”€â”€ database/
â”‚   â”‚   â”œâ”€â”€ __init__.py
â”‚   â”‚   â””â”€â”€ models.py          # SQLite database layer

![Dashboard Preview](assets/dashboard.png)

â”‚   â””â”€â”€ ai/
â”‚       â”œâ”€â”€ __init__.py
â”‚       â””â”€â”€ qwen_client.py     # Qwen AI integration

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ data/
â”‚   â””â”€â”€ sample_logs/
â”‚       â”œâ”€â”€ security_events.json  # Synthetic attack scenarios

![Dashboard Preview](assets/dashboard.png)

â”‚       â””â”€â”€ normal_activity.csv   # Synthetic normal activity

![Dashboard Preview](assets/dashboard.png)

â”œâ”€â”€ tests/
â”‚   â”œâ”€â”€ __init__.py
â”‚   â””â”€â”€ test_sentinelai.py     # Comprehensive test suite

![Dashboard Preview](assets/dashboard.png)

â””â”€â”€ docs/
    â””â”€â”€ (additional documentation)
```

---

## ðŸ”’ Security & Privacy

![Dashboard Preview](assets/dashboard.png)


- **No hardcoded API keys** â€” all secrets via environment variables
- **Synthetic data only** â€” sample logs contain no real information
- **Local processing** â€” logs are parsed locally, never sent to external services
- **AI is optional** â€” all core features work without API connectivity
- **No automatic remediation** â€” detection only, human decision required
- **File validation** â€” uploaded files are validated before processing

---

## ðŸš§ Limitations & Future Improvements

![Dashboard Preview](assets/dashboard.png)


### Current Limitations (MVP)

![Dashboard Preview](assets/dashboard.png)

- SQLite for single-user use (not suitable for team deployment)
- No real-time log streaming (file-based import only)
- Detection rules are static (no machine learning)
- No user authentication/authorization
- Limited to Qwen AI provider

### Planned Improvements

![Dashboard Preview](assets/dashboard.png)

- [ ] PostgreSQL support for multi-user deployment
- [ ] Real-time log ingestion via syslog/HTTP endpoints
- [ ] Additional detection rules (MITRE ATT&CK mapping)
- [ ] Machine learning anomaly detection
- [ ] User authentication and role-based access
- [ ] Multi-provider AI support (OpenAI, Anthropic, local models)
- [ ] Docker containerization
- [ ] API endpoints for integration with SIEM tools
- [ ] Email/Slack alert notifications
- [ ] MITRE ATT&CK technique mapping

---

## ðŸ“„ License

![Dashboard Preview](assets/dashboard.png)


MIT License â€” see LICENSE file for details.

---

## ðŸ¤ Contributing

![Dashboard Preview](assets/dashboard.png)


Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

---

## âš ï¸ Disclaimer

![Dashboard Preview](assets/dashboard.png)


SentinelAI is a **demonstration and educational tool**. It is not a replacement for professional SIEM/SOC solutions. Use only with synthetic or authorized data. The authors are not responsible for misuse.

---

<div align="center">

**Built with ðŸ›¡ï¸ for the cybersecurity community**

*SentinelAI v1.0 â€” MVP*

</div>

