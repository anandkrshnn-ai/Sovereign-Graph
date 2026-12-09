"""Test-session defaults.

Production is the safe default for a *deployment* (`SOVEREIGN_ENV` defaults to
``production``), which means every app built in a test would refuse to start
without OIDC. Tests therefore opt into the dev posture here; a test that wants to
prove production behaviour sets ``SOVEREIGN_ENV=production`` itself, and that
wins because it runs after this fixture.
"""
import pytest


@pytest.fixture(autouse=True)
def _default_dev_env(monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
