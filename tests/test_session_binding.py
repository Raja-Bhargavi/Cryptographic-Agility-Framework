"""Tests for authenticated session-key derivation."""

import pytest

from core.session_binding import bind_session_key


SHARED_KEY = b"K" * 32
PSK = b"P" * 32
CLIENT_NONCE = b"C" * 32
SERVER_NONCE = b"S" * 32
TRANSCRIPT = b"T" * 32


def derive(
    shared_key=SHARED_KEY,
    psk=PSK,
    client_nonce=CLIENT_NONCE,
    server_nonce=SERVER_NONCE,
    transcript_hash=TRANSCRIPT,
):

    return bind_session_key(
        shared_key,
        psk,
        client_nonce,
        server_nonce,
        transcript_hash,
    )


def test_matching_inputs_produce_matching_keys():

    assert derive() == derive()
    assert len(derive()) == 32


def test_different_psk_changes_key():

    assert derive() != derive(psk=b"X" * 32)


def test_modified_transcript_changes_key():

    assert derive() != derive(
        transcript_hash=b"X" * 32
    )


def test_different_client_nonce_changes_key():

    assert derive() != derive(
        client_nonce=b"X" * 32
    )


def test_different_server_nonce_changes_key():

    assert derive() != derive(
        server_nonce=b"X" * 32
    )


def test_different_shared_secret_changes_key():

    assert derive() != derive(
        shared_key=b"X" * 32
    )


def test_invalid_psk_length_rejected():

    with pytest.raises(ValueError):
        derive(psk=b"invalid")
