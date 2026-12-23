"""Shared pytest fixtures: project root on sys.path, isolated temp database."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.database.models import SentinelDB  # noqa: E402


@pytest.fixture
def temp_db(tmp_path):
    return SentinelDB(tmp_path / "test.db")
