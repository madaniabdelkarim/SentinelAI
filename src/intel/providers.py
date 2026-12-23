"""
SentinelAI — Modular threat-intelligence enrichment.

Providers
---------
- LocalIndicatorProvider: offline JSON indicator file (bundled entries are
  SYNTHETIC documentation-range indicators for demos).
- MockThreatIntelProvider: deterministic mock for demonstrations, always
  labeled as mock data.
- VirusTotalProvider / AbuseIPDBProvider: optional external APIs. They are
  used ONLY when explicitly enabled in configuration AND an API key is set.

Safety
------
- External transmission is opt-in (IntelConfig.allow_external) and must be
  disclosed to the user in the UI before any lookup.
- IP indicators are validated before any request leaves the machine.
- Timeouts, rate limits (HTTP 429), missing keys and provider failures are
  handled gracefully and reported as such.
- Reputation results are labeled as REPORTS, never as confirmed malicious
  activity. A reputation score is not proof.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

from src.config import IntelConfig

logger = logging.getLogger(__name__)

VERDICTS = (
    "unknown", "no_reports", "reported_suspicious", "reported_malicious",
    "rate_limited", "error",
)


@dataclass
class Enrichment:
    indicator: str
    provider: str
    verdict: str
    detail: str
    confidence: str = "low"
    references: list[str] = field(default_factory=list)
    offline: bool = False
    mock: bool = False
    fetched_at: str = ""

    def __post_init__(self) -> None:
        if not self.fetched_at:
            self.fetched_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _valid_ip(indicator: str) -> bool:
    try:
        ipaddress.ip_address(indicator)
        return True
    except ValueError:
        return False


class LocalIndicatorProvider:
    """Offline indicator lookup from a local JSON file."""

    name = "local-offline"

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._indicators: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._indicators = {str(k): v for k, v in data.items() if isinstance(v, dict)}
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("local indicators load failed: %s", type(exc).__name__)

    def enrich(self, indicator: str) -> Enrichment:
        entry = self._indicators.get(indicator)
        if entry is None:
            return Enrichment(
                indicator=indicator, provider=self.name, verdict="unknown",
                detail="Not present in the local indicator file.", offline=True,
            )
        return Enrichment(
            indicator=indicator, provider=self.name,
            verdict=str(entry.get("verdict", "reported_suspicious")),
            detail=str(entry.get("note", "")),
            confidence=str(entry.get("confidence", "low")),
            references=[str(r) for r in entry.get("references", [])],
            offline=True,
        )


class MockThreatIntelProvider:
    """Deterministic mock provider for demonstrations. Always labeled mock."""

    name = "mock-demo"

    def enrich(self, indicator: str) -> Enrichment:
        if not _valid_ip(indicator):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Invalid IP indicator.", mock=True)
        score = sum(indicator.encode()) % 100
        if score >= 80:
            verdict, detail = "reported_malicious", f"MOCK: simulated abuse score {score}/100."
        elif score >= 50:
            verdict, detail = "reported_suspicious", f"MOCK: simulated abuse score {score}/100."
        else:
            verdict, detail = "no_reports", f"MOCK: simulated abuse score {score}/100."
        return Enrichment(
            indicator=indicator, provider=self.name, verdict=verdict,
            detail=detail + " Synthetic demonstration data — not real threat intelligence.",
            mock=True,
        )


class VirusTotalProvider:
    """VirusTotal v3 IP reputation. Requires an API key and explicit opt-in."""

    name = "virustotal"
    API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    def __init__(self, api_key: str, timeout: float = 10.0):
        self.api_key = api_key
        self.timeout = timeout

    def enrich(self, indicator: str) -> Enrichment:
        if not _valid_ip(indicator):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Invalid IP indicator.")
        if not self.api_key:
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="No API key configured.")
        try:
            resp = requests.get(
                self.API_URL.format(ip=indicator),
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            logger.info("virustotal request failed: %s", type(exc).__name__)
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail=f"Request failed ({type(exc).__name__}).")
        if resp.status_code == 429:
            return Enrichment(indicator=indicator, provider=self.name, verdict="rate_limited",
                              detail="VirusTotal rate limit reached; retry later.")
        if resp.status_code in (401, 403):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Authentication failed (check API key / quota).")
        if resp.status_code != 200:
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail=f"HTTP {resp.status_code}.")
        try:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Unexpected response structure.")
        total = sum(int(v) for v in stats.values() if isinstance(v, int))
        if malicious > 0:
            verdict = "reported_malicious"
        elif suspicious > 0:
            verdict = "reported_suspicious"
        else:
            verdict = "no_reports"
        return Enrichment(
            indicator=indicator, provider=self.name, verdict=verdict,
            detail=(
                f"{malicious}/{total} engines report malicious, {suspicious} suspicious. "
                "Reputation reports are not confirmation of malicious activity."
            ),
            confidence="medium" if malicious >= 3 else "low",
            references=[f"https://www.virustotal.com/gui/ip-address/{indicator}"],
        )


class AbuseIPDBProvider:
    """AbuseIPDB v2 check endpoint. Requires an API key and explicit opt-in."""

    name = "abuseipdb"
    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str, timeout: float = 10.0):
        self.api_key = api_key
        self.timeout = timeout

    def enrich(self, indicator: str) -> Enrichment:
        if not _valid_ip(indicator):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Invalid IP indicator.")
        if not self.api_key:
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="No API key configured.")
        try:
            resp = requests.get(
                self.API_URL,
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": indicator, "maxAgeInDays": "90"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            logger.info("abuseipdb request failed: %s", type(exc).__name__)
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail=f"Request failed ({type(exc).__name__}).")
        if resp.status_code == 429:
            return Enrichment(indicator=indicator, provider=self.name, verdict="rate_limited",
                              detail="AbuseIPDB rate limit reached; retry later.")
        if resp.status_code in (401, 403):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Authentication failed (check API key).")
        if resp.status_code != 200:
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail=f"HTTP {resp.status_code}.")
        try:
            data = resp.json()["data"]
            score = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return Enrichment(indicator=indicator, provider=self.name, verdict="error",
                              detail="Unexpected response structure.")
        if score >= 50:
            verdict = "reported_malicious"
        elif score > 0 or reports > 0:
            verdict = "reported_suspicious"
        else:
            verdict = "no_reports"
        return Enrichment(
            indicator=indicator, provider=self.name, verdict=verdict,
            detail=(
                f"Abuse confidence score {score}/100 from {reports} report(s) (90 days). "
                "Community reports are not confirmation of malicious activity."
            ),
            confidence="medium" if score >= 75 else "low",
            references=[f"https://www.abuseipdb.com/check/{indicator}"],
        )


class ThreatIntelService:
    """Aggregates the configured providers. External calls are opt-in only."""

    def __init__(self, cfg: IntelConfig | None = None):
        self.cfg = cfg or IntelConfig()
        self.providers: list[Any] = []
        if self.cfg.local_enabled:
            self.providers.append(LocalIndicatorProvider(self.cfg.local_indicators_path))
        if self.cfg.mock_enabled:
            self.providers.append(MockThreatIntelProvider())
        if self.cfg.allow_external:
            if self.cfg.virustotal_enabled and self.cfg.virustotal_api_key:
                self.providers.append(VirusTotalProvider(self.cfg.virustotal_api_key, self.cfg.timeout_seconds))
            if self.cfg.abuseipdb_enabled and self.cfg.abuseipdb_api_key:
                self.providers.append(AbuseIPDBProvider(self.cfg.abuseipdb_api_key, self.cfg.timeout_seconds))

    @property
    def external_active(self) -> bool:
        return any(isinstance(p, (VirusTotalProvider, AbuseIPDBProvider)) for p in self.providers)

    def provider_names(self) -> list[str]:
        return [p.name for p in self.providers]

    def enrich(self, indicator: str) -> list[Enrichment]:
        indicator = indicator.strip()
        if not _valid_ip(indicator):
            return [Enrichment(indicator=indicator, provider="validation", verdict="error",
                               detail="Not a valid IP address; nothing was sent anywhere.")]
        results = []
        for provider in self.providers:
            try:
                results.append(provider.enrich(indicator))
            except Exception as exc:
                logger.exception("provider %s failed", provider.name)
                results.append(Enrichment(
                    indicator=indicator, provider=provider.name, verdict="error",
                    detail=f"Provider failure ({type(exc).__name__}).",
                ))
        return results
