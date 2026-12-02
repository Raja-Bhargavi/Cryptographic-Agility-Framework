"""Bind negotiated key material to the authenticated handshake."""

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def bind_session_key(
    shared_key,
    psk,
    client_nonce,
    server_nonce,
    transcript_hash,
):
    """Derive a transcript-bound key authenticated by the PSK."""

    if len(shared_key) != 32:
        raise ValueError("Invalid shared key length")

    if len(psk) != 32:
        raise ValueError("Invalid PSK length")

    if len(client_nonce) != 32 or len(server_nonce) != 32:
        raise ValueError("Invalid handshake nonce length")

    if len(transcript_hash) != 32:
        raise ValueError("Invalid transcript hash length")

    salt = hmac.new(
        psk,
        b"crypto-agility-session-binding-v1:"
        + client_nonce
        + server_nonce
        + transcript_hash,
        hashlib.sha256,
    ).digest()

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"crypto-agility-authenticated-session-v1",
    ).derive(shared_key)
