"""
SentinelAI — Central configuration.

Single source of truth for detection thresholds, AI provider settings,
threat-intelligence options and data-retention policy.

Precedence (lowest to highest):
  1. Dataclass defaults (safe, conservative)
  2. Environment variables (.env supported via python-dotenv in app.py)
  3. config.local.json at the project root (written by the Settings page,
     gitignored — never commit personal configuration)

No secrets are ever written to config.local.json; API keys are read from
the environment only.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCAL_CONFIG_PATH = PROJECT_ROOT / "config.local.json"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "sentinelai.db"

SEVERITIES = ("critical", "high", "medium", "low")
INCIDENT_STATUSES = ("open", "investigating", "contained", "closed")
PRIORITIES = ("p1", "p2", "p3", "p4")


@dataclass
class DetectionConfig:
    """Thresholds and time windows for the built-in detection rules."""

    # Brute force (SA-0001)
    brute_force_threshold: int = 5
    brute_force_window_minutes: int = 10
    brute_force_high_threshold: int = 10
    brute_force_critical_threshold: int = 15

    # Password spraying (SA-0002): many accounts targeted from one IP
    spraying_min_accounts: int = 3
    spraying_min_failures_per_account: int = 2

    # Auth anomalies (SA-0004..0006)
    auth_failure_streak_threshold: int = 3
    auth_window_minutes: int = 30
    multi_ip_threshold: int = 3
    off_hours_detection_enabled: bool = True
    off_hours_start: int = 22  # 22:00 local log time
    off_hours_end: int = 6     # 06:00 local log time

    # Outbound activity (SA-0007..0008)
    suspicious_ports: list[int] = field(
        default_factory=lambda: [4444, 5555, 8888, 1337, 31337, 6666, 6667, 1234, 9001]
    )
    outbound_volume_threshold: int = 20
    outbound_window_minutes: int = 10
    outbound_many_destinations_threshold: int = 5

    # Sigma-subset rules
    sigma_enabled: bool = True
    sigma_rules_dir: str = str(PROJECT_ROOT / "rules" / "sigma")


@dataclass
class AIConfig:
    """AI provider settings. Qwen is the default; any OpenAI-compatible
    endpoint can be configured. The API key is read from the environment
    only and is never persisted or logged."""

    provider: str = "qwen"
    model: str = "qwen-plus"
    base_url: str = "https://dashscope.aliyuncs.com/compatible-mode/v1"
    timeout_seconds: float = 30.0
    max_tokens: int = 1500
    temperature: float = 0.2
    api_key_env: str = "QWEN_API_KEY"

    @property
    def api_key(self) -> str:
        key = os.getenv(self.api_key_env, "") or os.getenv("AI_API_KEY", "")
        if key.strip() in ("", "your_qwen_api_key_here", "changeme"):
            return ""
        return key.strip()


@dataclass
class IntelConfig:
    """Threat-intelligence enrichment. External providers are OFF by
    default and require both an API key and explicit opt-in."""

    local_enabled: bool = True
    mock_enabled: bool = False
    allow_external: bool = False
    virustotal_enabled: bool = False
    abuseipdb_enabled: bool = False
    timeout_seconds: float = 10.0
    local_indicators_path: str = str(
        PROJECT_ROOT / "data" / "threat_intel" / "local_indicators.json"
    )

    @property
    def virustotal_api_key(self) -> str:
        return os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    @property
    def abuseipdb_api_key(self) -> str:
        return os.getenv("ABUSEIPDB_API_KEY", "").strip()


@dataclass
class AppConfig:
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    ai: AIConfig = field(default_factory=AIConfig)
    intel: IntelConfig = field(default_factory=IntelConfig)
    db_path: str = str(DEFAULT_DB_PATH)
    retention_days: int = 30
    analyst_name: str = "analyst"
    max_upload_bytes: int = 5 * 1024 * 1024  # 5 MB per file
    max_events_per_import: int = 20_000


def _apply_dict(target: Any, data: dict[str, Any]) -> None:
    """Copy known fields from *data* onto dataclass *target*, with type coercion."""
    valid = {f.name: f for f in fields(target)}
    for key, value in data.items():
        if key not in valid:
            logger.warning("config: ignoring unknown key %r", key)
            continue
        current = getattr(target, key)
        try:
            if isinstance(current, bool):
                value = str(value).lower() in ("1", "true", "yes", "on")
            elif isinstance(current, int) and not isinstance(current, bool):
                value = int(value)
            elif isinstance(current, float):
                value = float(value)
            elif isinstance(current, list):
                value = [int(v) for v in value] if current and isinstance(current[0], int) else list(value)
        except (TypeError, ValueError):
            logger.warning("config: invalid value for %s=%r, keeping default", key, value)
            continue
        setattr(target, key, value)


def load_config(local_path: str | Path | None = None) -> AppConfig:
    """Build configuration from defaults + environment + local JSON overlay."""
    cfg = AppConfig()

    # Environment overrides (non-secret settings only)
    env = os.environ
    if env.get("QWEN_MODEL"):
        cfg.ai.model = env["QWEN_MODEL"]
    if env.get("QWEN_BASE_URL"):
        cfg.ai.base_url = env["QWEN_BASE_URL"]
    if env.get("AI_PROVIDER"):
        cfg.ai.provider = env["AI_PROVIDER"]
    if env.get("AI_MODEL"):
        cfg.ai.model = env["AI_MODEL"]
    if env.get("AI_BASE_URL"):
        cfg.ai.base_url = env["AI_BASE_URL"]
    if env.get("AI_TIMEOUT_SECONDS"):
        try:
            cfg.ai.timeout_seconds = float(env["AI_TIMEOUT_SECONDS"])
        except ValueError:
            logger.warning("config: invalid AI_TIMEOUT_SECONDS, keeping default")
    if env.get("SENTINEL_DB_PATH"):
        cfg.db_path = env["SENTINEL_DB_PATH"]
    if env.get("SENTINEL_RETENTION_DAYS"):
        try:
            cfg.retention_days = max(1, int(env["SENTINEL_RETENTION_DAYS"]))
        except ValueError:
            logger.warning("config: invalid SENTINEL_RETENTION_DAYS, keeping default")
    if env.get("SENTINEL_ANALYST_NAME"):
        cfg.analyst_name = env["SENTINEL_ANALYST_NAME"].strip()[:64] or "analyst"

    # Local JSON overlay (written by the Settings page)
    path = Path(local_path) if local_path else LOCAL_CONFIG_PATH
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for section in ("detection", "ai", "intel"):
                    if isinstance(data.get(section), dict):
                        _apply_dict(getattr(cfg, section), data[section])
                top = {k: v for k, v in data.items() if k not in ("detection", "ai", "intel")}
                _apply_dict(cfg, top)
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("config: could not read %s (%s); using defaults", path, type(exc).__name__)
    return cfg


def save_local_config(cfg: AppConfig, local_path: str | Path | None = None) -> Path:
    """Persist non-secret configuration. API keys are properties, not
    dataclass fields, so they are never serialized by asdict()."""
    path = Path(local_path) if local_path else LOCAL_CONFIG_PATH
    data = asdict(cfg)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path
