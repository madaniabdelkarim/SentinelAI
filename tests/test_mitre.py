"""MITRE mapping tests: only verified IDs, correct URL forms, rule coverage."""

from src.detection.mitre import (
    RULE_TECHNIQUES,
    technique_info,
    techniques_for_rule,
    techniques_from_sigma_tags,
)
from src.detection.rules import run_all_rules


class TestTechniqueInfo:
    def test_known_technique(self):
        info = technique_info("T1110")
        assert info is not None
        assert info["technique_name"] == "Brute Force"
        assert "Credential Access" in info["tactics"]
        assert info["reference_url"] == "https://attack.mitre.org/techniques/T1110/"

    def test_subtechnique_url_form(self):
        info = technique_info("T1059.001")
        assert info is not None
        assert info["reference_url"] == "https://attack.mitre.org/techniques/T1059/001/"

    def test_invented_id_refused(self):
        assert technique_info("T9999") is None
        assert technique_info("T1110.999") is None

    def test_every_rule_mapping_resolves(self):
        for rule_id, tids in RULE_TECHNIQUES.items():
            assert tids, rule_id
            for tid in tids:
                assert technique_info(tid) is not None, (rule_id, tid)

    def test_sigma_tags_mapping(self):
        infos = techniques_from_sigma_tags(["attack.credential_access.t1110.003", "attack.execution"])
        assert len(infos) == 1
        assert infos[0]["technique_id"] == "T1110.003"

    def test_unknown_sigma_tag_skipped_not_invented(self):
        assert techniques_from_sigma_tags(["attack.execution.t9999"]) == []

    def test_extra_techniques_deduplicated(self):
        infos = techniques_for_rule("SA-0003", ["T1027", "T1027"])
        ids = [t["technique_id"] for t in infos]
        assert ids.count("T1027") == 1


class TestAlertAnnotation:
    def test_alerts_carry_mitre(self):
        events = [
            {"timestamp": f"2026-12-13T08:{i:02d}:00", "source_ip": "1.2.3.4",
             "username": "v", "event_type": "login_failed", "description": "x"}
            for i in range(6)
        ]
        alerts = run_all_rules(events)
        assert alerts
        for alert in alerts:
            assert alert["mitre"], alert["rule_id"]
            for tech in alert["mitre"]:
                assert tech["reference_url"].startswith("https://attack.mitre.org/")
