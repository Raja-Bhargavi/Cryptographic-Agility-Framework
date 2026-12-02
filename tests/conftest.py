"""Shared configuration for automated tests."""

import secrets
import pytest


@pytest.fixture(autouse=True)
def configure_test_psk(monkeypatch):
    monkeypatch.setenv(
        "CRYPTO_AGILITY_PSK",
        secrets.token_hex(32),
    )
