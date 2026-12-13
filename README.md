# SentinelAI - AI-Assisted SOC Analysis Platform

![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python) ![Streamlit](https://img.shields.io/badge/Streamlit-App-FF4B4B?logo=streamlit) ![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite) ![License](https://img.shields.io/badge/License-MIT-green)

A lightweight, AI-assisted Security Operations Center (SOC) dashboard and log analysis platform built with Python, Streamlit, and SQLite. It analyzes security logs, detects suspicious activity using explainable rules, tracks incidents, generates reports, and integrates Qwen AI for incident explanation and investigation guidance.

## Project Overview

- Import and validate JSON/CSV security logs with field normalization
- Detect threats using explainable rules with risk scores (0-100)
- Track incidents across their lifecycle (open, investigating, contained, closed) with SQLite persistence
- Export Markdown incident reports and CSV files
- Use Qwen AI (QWEN_API_KEY) for incident explanation with rule-based fallback

## Screenshots

### dashboard
![dashboard](assets/dashboard.png)

## Quick Start

```bash
git clone https://github.com/madaniabdelkarim/SentinelAI.git
cd SentinelAI
pip install -r requirements.txt
streamlit run app.py
```