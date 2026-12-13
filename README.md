# 🛡️ SentinelAI — AI-Assisted SOC Analysis Platform

> A professional cybersecurity SOC dashboard that analyzes security logs, detects suspicious activities, calculates risk scores, and uses Qwen AI to explain incidents.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-red)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📋 Project Overview

SentinelAI is a lightweight, AI-powered Security Operations Center (SOC) analysis platform designed for security analysts who need to:

- **Import and analyze** security logs (JSON/CSV)
- **Detect threats** using explainable Python-based detection rules
- **Track incidents** with full lifecycle management
- **Leverage AI** (Qwen) for incident explanation and investigation guidance
- **Generate reports** for documentation and compliance

Built for systems with **8GB RAM and no GPU** — uses API-based AI instead of local models.

---

## 🏗️ Architecture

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

## ✨ Features

### A. Security Log Analyzer
- Import JSON and CSV log files
- Automatic field normalization (handles multiple field name conventions)
- Timestamp parsing across multiple formats
- Severity normalization
- File validation with detailed error reporting

### B. Threat Detection Engine
Five explainable detection rules:

| Rule | Description | Severity Range |
|------|-------------|----------------|
| **Brute-Force Login** | Multiple failed logins from same IP | Medium → Critical |
| **Suspicious PowerShell** | Encoded commands, download cradles, attack tools | High → Critical |
| **Unusual Auth Patterns** | Success after failures, multi-IP logins | Medium → High |
| **Suspicious Outbound** | C2 ports, high-volume connections | Medium → Critical |
| **Privilege Escalation** | Escalation events, suspicious service installs | High → Critical |

Each alert includes:
- Detection rule name
- Supporting evidence (from actual data only)
- Severity classification
- Risk score (0–100)
- Recommended investigation steps

### C. Incident Management
- Create and track incidents with full lifecycle
- Filter by severity and status (open → investigating → contained → closed)
- SQLite persistence across sessions
- Investigation step tracking

### D. Qwen AI Security Analyst
- Explain incidents using actual event evidence
- Summarize suspicious activity patterns
- Suggest detailed investigation steps
- Generate comprehensive incident reports
- Custom security queries
- **Graceful degradation**: works without API key (rule-based fallbacks)
- **Never invents evidence** — analyzes only what's provided

### E. Professional Dashboard
- Dark SOC-themed interface
- KPI metrics (events, alerts, critical incidents)
- Severity distribution chart
- Event timeline visualization
- Recent security events table
- Top alerts with risk scores

### F. Reporting
- Downloadable Markdown incident reports
- CSV export for alerts
- CSV export for events
- AI-enhanced reports when Qwen is configured

---

## 🚀 Installation

### Prerequisites
- Python 3.11+
- 4GB+ RAM (8GB recommended)
- No GPU required

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/SentinelAI.git
cd SentinelAI

# 2. Create virtual environment
python -m venv venv

# Activate on Windows:
venv\Scripts\activate
# Activate on macOS/Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment (optional — for AI features)
cp .env.example .env
# Edit .env and add your Qwen API key

# 5. Run the application
streamlit run app.py
```

The dashboard opens at **http://localhost:8501**

---

## ⚙️ Configuration

### Environment Variables

Create a `.env` file (or copy from `.env.example`):

```env
# Qwen API Configuration
QWEN_API_KEY=your_qwen_api_key_here
QWEN_MODEL=qwen-plus
QWEN_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
```

| Variable | Description | Required |
|----------|-------------|----------|
| `QWEN_API_KEY` | Your Qwen/DashScope API key | No* |
| `QWEN_MODEL` | Model to use (default: qwen-plus) | No |
| `QWEN_BASE_URL` | API base URL | No |

*\*The application works fully without AI — detection rules, dashboards, and reports all function without an API key.*

### Getting a Qwen API Key

1. Visit [Alibaba Cloud DashScope](https://dashscope.console.aliyun.com/)
2. Create an account and generate an API key
3. Add it to your `.env` file

---

## 📸 Screenshots

### Dashboard
> *Dark-themed SOC dashboard with KPIs, severity distribution, and event timeline*

### Threat Detection
> *Explainable alerts with evidence, risk scores, and investigation steps*

### Incident Management
> *Full incident lifecycle tracking with status updates*

### AI Analysis
> *Qwen-powered incident explanation and investigation guidance*

---

## 📖 Sample Use Case

### Scenario: Detecting a Brute-Force Attack

1. **Load Data**: Click "Load Sample Data" to import synthetic security logs
2. **View Dashboard**: See 35 events with multiple alerts highlighted
3. **Review Alerts**: The brute-force detector flags 6 failed logins from `192.168.1.105`
4. **Investigate**: Each alert shows evidence, risk score (60-95), and investigation steps
5. **Create Incident**: Click "Create Incident" to track the brute-force attack
6. **AI Analysis**: With Qwen configured, get AI-powered explanation and recommendations
7. **Export Report**: Download a Markdown incident report for documentation

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src --cov-report=term-missing

# Run specific test class
pytest tests/test_sentinelai.py::TestDetectionRules -v
```

### Test Coverage
- **Log Parser**: JSON/CSV parsing, field normalization, validation
- **Detection Rules**: All 5 rules with positive/negative cases
- **Database**: CRUD operations, session isolation
- **Reports**: Markdown generation, CSV export
- **Integration**: Full pipeline from parse → detect → store → report

---

## 📁 Project Structure

```
SentinelAI/
├── app.py                      # Main Streamlit application
├── requirements.txt            # Python dependencies
├── .env.example               # Environment template
├── .gitignore                 # Git ignore rules
├── README.md                  # This file
├── src/
│   ├── __init__.py
│   ├── detection/
│   │   ├── __init__.py
│   │   └── rules.py           # 5 threat detection rules
│   ├── analysis/
│   │   ├── __init__.py
│   │   ├── log_parser.py      # JSON/CSV log parsing
│   │   └── report_generator.py # Report & CSV export
│   ├── database/
│   │   ├── __init__.py
│   │   └── models.py          # SQLite database layer
│   └── ai/
│       ├── __init__.py
│       └── qwen_client.py     # Qwen AI integration
├── data/
│   └── sample_logs/
│       ├── security_events.json  # Synthetic attack scenarios
│       └── normal_activity.csv   # Synthetic normal activity
├── tests/
│   ├── __init__.py
│   └── test_sentinelai.py     # Comprehensive test suite
└── docs/
    └── (additional documentation)
```

---

## 🔒 Security & Privacy

- **No hardcoded API keys** — all secrets via environment variables
- **Synthetic data only** — sample logs contain no real information
- **Local processing** — logs are parsed locally, never sent to external services
- **AI is optional** — all core features work without API connectivity
- **No automatic remediation** — detection only, human decision required
- **File validation** — uploaded files are validated before processing

---

## 🚧 Limitations & Future Improvements

### Current Limitations (MVP)
- SQLite for single-user use (not suitable for team deployment)
- No real-time log streaming (file-based import only)
- Detection rules are static (no machine learning)
- No user authentication/authorization
- Limited to Qwen AI provider

### Planned Improvements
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

## 📄 License

MIT License — see LICENSE file for details.

---

## 🤝 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

---

## ⚠️ Disclaimer

SentinelAI is a **demonstration and educational tool**. It is not a replacement for professional SIEM/SOC solutions. Use only with synthetic or authorized data. The authors are not responsible for misuse.

---

<div align="center">

**Built with 🛡️ for the cybersecurity community**

*SentinelAI v1.0 — MVP*

</div>
