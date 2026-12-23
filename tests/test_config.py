"""Configuration tests: defaults, env overrides, local overlay, secret safety."""

import json

from src.config import AIConfig, AppConfig, load_config, save_local_config


class TestDefaults:
    def test_safe_defaults(self):
        cfg = AppConfig()
        assert cfg.detection.brute_force_threshold == 5
        assert cfg.intel.allow_external is False
        assert cfg.ai.timeout_seconds == 30.0
        assert cfg.retention_days == 30

    def test_placeholder_key_treated_as_missing(self, monkeypatch):
        monkeypatch.setenv("QWEN_API_KEY", "your_qwen_api_key_here")
        assert AIConfig().api_key == ""


class TestLoading:
    def test_env_override(self, monkeypatch, tmp_path):
        monkeypatch.setenv("QWEN_MODEL", "qwen-max")
        monkeypatch.setenv("SENTINEL_RETENTION_DAYS", "7")
        cfg = load_config(tmp_path / "none.json")
        assert cfg.ai.model == "qwen-max"
        assert cfg.retention_days == 7

    def test_invalid_env_keeps_default(self, monkeypatch, tmp_path):
        monkeypatch.setenv("SENTINEL_RETENTION_DAYS", "banana")
        cfg = load_config(tmp_path / "none.json")
        assert cfg.retention_days == 30

    def test_local_overlay(self, tmp_path):
        path = tmp_path / "config.local.json"
        path.write_text(json.dumps({
            "detection": {"brute_force_threshold": 9},
            "retention_days": 14,
            "unknown_key": 1,
        }), encoding="utf-8")
        cfg = load_config(path)
        assert cfg.detection.brute_force_threshold == 9
        assert cfg.retention_days == 14

    def test_corrupt_overlay_keeps_defaults(self, tmp_path):
        path = tmp_path / "config.local.json"
        path.write_text("{corrupt", encoding="utf-8")
        cfg = load_config(path)
        assert cfg.detection.brute_force_threshold == 5

    def test_bool_coercion_in_overlay(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text(json.dumps({"detection": {"off_hours_detection_enabled": "false"}}), encoding="utf-8")
        assert load_config(path).detection.off_hours_detection_enabled is False


class TestSecretSafety:
    def test_saved_config_contains_no_api_keys(self, monkeypatch, tmp_path):
        monkeypatch.setenv("QWEN_API_KEY", "sk-SUPER-SECRET-123")
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-SECRET-456")
        cfg = load_config(tmp_path / "none.json")
        out = save_local_config(cfg, tmp_path / "saved.json")
        text = out.read_text(encoding="utf-8")
        assert "sk-SUPER-SECRET-123" not in text
        assert "vt-SECRET-456" not in text
        # api_key_env stores the variable NAME, never a value; no key fields exist.
        assert '"api_key":' not in text
        assert '"virustotal_api_key":' not in text
        assert '"abuseipdb_api_key":' not in text
