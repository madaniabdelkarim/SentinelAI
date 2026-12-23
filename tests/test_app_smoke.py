"""End-to-end UI smoke tests using Streamlit's AppTest harness.

Runs the real app.py against an isolated temporary database, visits every
page, and exercises the sample-data import workflow through the UI.
"""

import os

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")
AppTest = st_testing.AppTest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app.py")
PAGES = [
    "SOC Overview", "Event Explorer", "Detection Center",
    "Incident Investigation", "AI Analyst", "Reports", "Settings",
]


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "ui_test.db"))
    monkeypatch.delenv("QWEN_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    at = AppTest.from_file(APP_PATH, default_timeout=60)
    at.run()
    return at


def _assert_no_exception(at):
    assert not at.exception, f"App raised: {[e.value for e in at.exception]}"


class TestPages:
    def test_default_page_renders(self, app):
        _assert_no_exception(app)

    @pytest.mark.parametrize("page", PAGES)
    def test_every_page_renders(self, app, page):
        app.radio[0].set_value(page).run()
        _assert_no_exception(app)


class TestImportWorkflow:
    def test_sample_import_then_detection_and_incident(self, app, tmp_path):
        # Import sample data through the UI
        app.radio[0].set_value("Event Explorer").run()
        _assert_no_exception(app)
        load_buttons = [b for b in app.button if b.label == "Load sample data"]
        assert load_buttons, "sample import button not found"
        load_buttons[0].click().run()
        _assert_no_exception(app)

        from src.database.models import SentinelDB
        db = SentinelDB(tmp_path / "ui_test.db")
        session = db.get_workspace_session()
        assert db.count_events(session) > 50
        alerts = db.get_alerts(session)
        assert len(alerts) >= 5
        assert any(a["rule_id"] == "SA-0001" for a in alerts)

        # Detection Center shows alerts
        app.radio[0].set_value("Detection Center").run()
        _assert_no_exception(app)

        # Create an incident from the first alert via the UI
        create_buttons = [b for b in app.button if b.label == "Create incident"]
        assert create_buttons
        create_buttons[0].click().run()
        _assert_no_exception(app)
        incidents = db.get_incidents(session)
        assert len(incidents) == 1
        assert incidents[0]["alert_ids"]

        # Incident page renders with the new incident
        app.radio[0].set_value("Incident Investigation").run()
        _assert_no_exception(app)

        # Reports page renders
        app.radio[0].set_value("Reports").run()
        _assert_no_exception(app)
