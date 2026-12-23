"""Threat-intel tests: offline/mock providers, API error handling, opt-in gating."""


import pytest
import requests

from src.config import PROJECT_ROOT, IntelConfig
from src.intel.providers import (
    AbuseIPDBProvider,
    LocalIndicatorProvider,
    MockThreatIntelProvider,
    ThreatIntelService,
    VirusTotalProvider,
)


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


VT_PAYLOAD = {"data": {"attributes": {"last_analysis_stats": {
    "malicious": 5, "suspicious": 2, "harmless": 60, "undetected": 10,
}}}}
ABUSE_PAYLOAD = {"data": {"abuseConfidenceScore": 87, "totalReports": 14}}


@pytest.fixture
def no_requests(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network call attempted when it should not happen")
    monkeypatch.setattr(requests, "get", forbidden)


class TestLocalProvider:
    def test_bundled_synthetic_indicator(self):
        provider = LocalIndicatorProvider(PROJECT_ROOT / "data" / "threat_intel" / "local_indicators.json")
        result = provider.enrich("203.0.113.50")
        assert result.verdict == "reported_suspicious"
        assert result.offline
        assert "SYNTHETIC" in result.detail

    def test_unknown_indicator(self):
        provider = LocalIndicatorProvider(PROJECT_ROOT / "data" / "threat_intel" / "local_indicators.json")
        assert provider.enrich("8.8.8.8").verdict == "unknown"

    def test_missing_file_graceful(self, tmp_path):
        provider = LocalIndicatorProvider(tmp_path / "missing.json")
        assert provider.enrich("1.1.1.1").verdict == "unknown"


class TestMockProvider:
    def test_deterministic_and_labeled(self):
        provider = MockThreatIntelProvider()
        a = provider.enrich("203.0.113.50")
        b = provider.enrich("203.0.113.50")
        assert a.verdict == b.verdict
        assert a.mock and "MOCK" in a.detail

    def test_invalid_ip(self):
        assert MockThreatIntelProvider().enrich("not-an-ip").verdict == "error"


class TestVirusTotal:
    def test_malicious_reports(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(200, VT_PAYLOAD))
        result = VirusTotalProvider("key").enrich("203.0.113.50")
        assert result.verdict == "reported_malicious"
        assert "not confirmation" in result.detail

    def test_rate_limit(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(429))
        assert VirusTotalProvider("key").enrich("1.2.3.4").verdict == "rate_limited"

    def test_auth_failure(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(401))
        assert VirusTotalProvider("key").enrich("1.2.3.4").verdict == "error"

    def test_timeout(self, monkeypatch):
        def raise_timeout(*a, **k):
            raise requests.exceptions.Timeout()
        monkeypatch.setattr(requests, "get", raise_timeout)
        assert VirusTotalProvider("key").enrich("1.2.3.4").verdict == "error"

    def test_missing_key_no_request(self, no_requests):
        assert VirusTotalProvider("").enrich("1.2.3.4").verdict == "error"

    def test_invalid_ip_no_request(self, no_requests):
        assert VirusTotalProvider("key").enrich("999.1.1.1").verdict == "error"

    def test_malformed_response(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(200, {"unexpected": True}))
        assert VirusTotalProvider("key").enrich("1.2.3.4").verdict == "error"


class TestAbuseIPDB:
    def test_high_score(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(200, ABUSE_PAYLOAD))
        result = AbuseIPDBProvider("key").enrich("203.0.113.50")
        assert result.verdict == "reported_malicious"
        assert "not confirmation" in result.detail

    def test_no_reports(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(
            200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}))
        assert AbuseIPDBProvider("key").enrich("1.2.3.4").verdict == "no_reports"

    def test_rate_limit(self, monkeypatch):
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(429))
        assert AbuseIPDBProvider("key").enrich("1.2.3.4").verdict == "rate_limited"


class TestServiceGating:
    def test_external_off_by_default(self, no_requests, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "key")
        cfg = IntelConfig(virustotal_enabled=True)  # allow_external defaults False
        service = ThreatIntelService(cfg)
        assert not service.external_active
        results = service.enrich("203.0.113.50")
        assert all(r.offline or r.mock for r in results)

    def test_external_requires_key_too(self, no_requests, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        cfg = IntelConfig(allow_external=True, virustotal_enabled=True)
        assert not ThreatIntelService(cfg).external_active

    def test_external_enabled_with_key(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "key")
        monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(200, VT_PAYLOAD))
        cfg = IntelConfig(allow_external=True, virustotal_enabled=True, mock_enabled=False)
        service = ThreatIntelService(cfg)
        assert service.external_active
        results = service.enrich("203.0.113.50")
        assert any(r.provider == "virustotal" for r in results)

    def test_invalid_ip_never_transmitted(self, no_requests):
        service = ThreatIntelService(IntelConfig())
        results = service.enrich("definitely not an ip")
        assert results[0].verdict == "error"

    def test_provider_failure_isolated(self, monkeypatch):
        class Broken:
            name = "broken"
            def enrich(self, indicator):
                raise RuntimeError("provider crashed")
        service = ThreatIntelService(IntelConfig(local_enabled=False))
        service.providers.append(Broken())
        results = service.enrich("1.2.3.4")
        assert results[0].verdict == "error"
