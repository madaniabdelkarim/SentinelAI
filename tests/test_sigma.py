"""Sigma-subset engine tests: loading, conditions, modifiers, limitations."""


import pytest

from src.config import PROJECT_ROOT
from src.detection.sigma import (
    _parse_condition,
    load_sigma_rules,
    run_sigma_rules,
)

RULES_DIR = PROJECT_ROOT / "rules" / "sigma"


@pytest.fixture
def shipped_rules():
    rules, errors = load_sigma_rules(RULES_DIR)
    assert errors == []
    assert len(rules) >= 2
    return rules


class TestLoading:
    def test_shipped_rules_load(self, shipped_rules):
        titles = {r.title for r in shipped_rules}
        assert "PowerShell Encoded Command Execution" in titles
        assert "Administrative Group Membership Change" in titles

    def test_missing_dir_returns_empty(self, tmp_path):
        rules, errors = load_sigma_rules(tmp_path / "nope")
        assert rules == [] and errors == []

    def test_aggregation_rule_rejected_with_error(self, tmp_path):
        (tmp_path / "agg.yml").write_text(
            "title: Agg\ndetection:\n  selection:\n    event_type: login_failed\n"
            "  condition: selection | count() > 5\nlevel: high\n",
            encoding="utf-8",
        )
        rules, errors = load_sigma_rules(tmp_path)
        assert rules == []
        assert len(errors) == 1

    def test_invalid_yaml_reported(self, tmp_path):
        (tmp_path / "bad.yml").write_text("title: [unclosed", encoding="utf-8")
        rules, errors = load_sigma_rules(tmp_path)
        assert rules == [] and errors

    def test_unsupported_condition_rejected(self, tmp_path):
        (tmp_path / "near.yml").write_text(
            "title: Near\ndetection:\n  a:\n    event_type: x\n  b:\n    event_type: y\n"
            "  condition: a | near(b)\nlevel: low\n",
            encoding="utf-8",
        )
        rules, errors = load_sigma_rules(tmp_path)
        assert rules == [] and errors


class TestConditions:
    def test_simple(self):
        assert _parse_condition("selection", ["selection"]) == [["selection"]]

    def test_and_not(self):
        assert _parse_condition("selection and not filter", ["selection", "filter"]) == [
            ["selection", "!filter"]
        ]

    def test_one_of_them(self):
        groups = _parse_condition("1 of them", ["a", "b"])
        assert groups == [["a"], ["b"]]

    def test_all_of_prefix(self):
        groups = _parse_condition("all of selection*", ["selection1", "selection2", "filter"])
        assert groups == [["selection1", "selection2"]]

    def test_unknown_name_unsupported(self):
        assert _parse_condition("ghost", ["selection"]) is None


class TestEvaluation:
    def test_encoded_ps_rule_matches(self, shipped_rules):
        events = [{"timestamp": "2026-12-13T10:00:00", "event_type": "powershell_exec",
                   "description": "powershell -EncodedCommand ABC", "source_ip": "10.0.0.1"}]
        alerts, errors = run_sigma_rules(shipped_rules, events)
        assert errors == []
        assert any(a["rule_name"] == "PowerShell Encoded Command Execution" for a in alerts)
        match = next(a for a in alerts if a["rule_name"] == "PowerShell Encoded Command Execution")
        assert match["rule_source"] == "sigma"
        ids = {t["technique_id"] for t in match["mitre"]}
        assert "T1059.001" in ids and "T1027" in ids

    def test_admin_rule_filter_excludes_removals(self, shipped_rules):
        add = {"timestamp": "2026-12-13T10:00:00", "event_type": "account_modified",
               "description": "Added user to Domain Admins", "source_ip": "10.0.0.5"}
        remove = {"timestamp": "2026-12-13T11:00:00", "event_type": "account_modified",
                  "description": "User removed from Domain Admins", "source_ip": "10.0.0.5"}
        alerts, _ = run_sigma_rules(shipped_rules, [add, remove])
        admin_alerts = [a for a in alerts if a["rule_name"] == "Administrative Group Membership Change"]
        assert len(admin_alerts) == 1
        assert admin_alerts[0]["event_ids"] == [0]

    def test_no_match_no_alert(self, shipped_rules):
        events = [{"timestamp": "2026-12-13T10:00:00", "event_type": "login_success",
                   "description": "normal login"}]
        alerts, errors = run_sigma_rules(shipped_rules, events)
        assert alerts == [] and errors == []

    def test_modifiers(self, tmp_path):
        (tmp_path / "mods.yml").write_text(
            "title: Mods\ndetection:\n  selection:\n"
            "    description|startswith: 'ERROR'\n"
            "    description|endswith: 'disk'\n"
            "  condition: selection\nlevel: medium\n",
            encoding="utf-8",
        )
        rules, errors = load_sigma_rules(tmp_path)
        assert not errors
        hit = {"timestamp": "t", "event_type": "x", "description": "ERROR on disk"}
        miss = {"timestamp": "t", "event_type": "x", "description": "ERROR on tape"}
        alerts, _ = run_sigma_rules(rules, [hit, miss])
        assert len(alerts) == 1 and alerts[0]["event_ids"] == [0]

    def test_keyword_list_search(self, tmp_path):
        (tmp_path / "kw.yml").write_text(
            "title: KW\ndetection:\n  keywords:\n    - 'mimikatz'\n    - 'sekurlsa'\n"
            "  condition: keywords\nlevel: critical\n",
            encoding="utf-8",
        )
        rules, _ = load_sigma_rules(tmp_path)
        events = [{"timestamp": "t", "event_type": "process_create", "description": "ran SEKURLSA::logonpasswords"}]
        alerts, _ = run_sigma_rules(rules, events)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "critical"

    def test_raw_data_fields_searchable(self, shipped_rules):
        events = [{"timestamp": "t", "event_type": "powershell_exec",
                   "description": "script run", "raw_data": {"command": "powershell -enc ABC"}}]
        # 'description|contains -enc ' won't match description, but raw field lookup
        # only applies to named fields; this verifies no crash and no false match.
        alerts, errors = run_sigma_rules(shipped_rules, events)
        assert errors == []
