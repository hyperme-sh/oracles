"""No network, provider keys or user credentials."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from jwt import InvalidTokenError
from oracles_service import browser_keys


def test_unknown_keys_share_a_snapshot_and_rotation_refreshes(monkeypatch):
    now = 100
    monkeypatch.setattr(browser_keys, "monotonic", lambda: now)
    monkeypatch.setattr(browser_keys, "get_unverified_header", lambda value: {"kid": value})
    keys = browser_keys.BrowserKeys("https://issuer.example/keys", {})
    previous = SimpleNamespace(key_id="previous")
    current = SimpleNamespace(key_id="current")
    fetch = Mock(side_effect=[[previous], [current]])
    monkeypatch.setattr(keys, "get_signing_keys", fetch)
    assert keys.get_signing_key_from_jwt("previous") is previous
    for unknown in ("other", "current"):
        with pytest.raises(InvalidTokenError):
            keys.get_signing_key_from_jwt(unknown)
    assert fetch.call_count == 1
    now += 60
    assert keys.get_signing_key_from_jwt("current") is current
    with pytest.raises(InvalidTokenError):
        keys.get_signing_key_from_jwt("previous")
    assert fetch.call_count == 2


def test_fetch_failure_backs_off_and_busy_validator_never_waits(monkeypatch):
    monkeypatch.setattr(browser_keys, "get_unverified_header", lambda value: {"kid": value})
    keys = browser_keys.BrowserKeys("https://issuer.example/keys", {})
    fetch = Mock(side_effect=InvalidTokenError())
    monkeypatch.setattr(keys, "get_signing_keys", fetch)
    with keys._gate, pytest.raises(InvalidTokenError):
        keys.get_signing_key_from_jwt("key")
    fetch.assert_not_called()
    for _ in range(2):
        with pytest.raises(InvalidTokenError):
            keys.get_signing_key_from_jwt("key")
    fetch.assert_called_once()
