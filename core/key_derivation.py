"""Derive directional application traffic keys."""

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import (
    HKDF,
)

from providers.symmetric_provider import (
    SymmetricProvider,
)


@dataclass(frozen=True)
class TrafficKeys:

    client_to_server_key: bytes = field(repr=False)

    server_to_client_key: bytes = field(repr=False)

    client_nonce_prefix: bytes = field(repr=False)

    server_nonce_prefix: bytes = field(repr=False)


def derive_traffic_keys(
    session_key,
    transcript_hash,
    algorithm,
):

    if (
        not isinstance(session_key, bytes)
        or len(session_key) != 32
    ):

        raise ValueError(
            "Session key must contain 32 bytes"
        )

    if (
        not isinstance(transcript_hash, bytes)
        or len(transcript_hash) != 32
    ):

        raise ValueError(
            "Transcript hash must contain 32 bytes"
        )

    if algorithm not in (
        SymmetricProvider.SUPPORTED_ALGORITHMS
    ):

        raise ValueError(
            "Unsupported traffic encryption algorithm"
        )

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=72,
        salt=transcript_hash,
        info=(
            b"crypto-agility-traffic-v1:"
            + algorithm.encode("ascii")
        ),
    ).derive(session_key)

    return TrafficKeys(

        client_to_server_key=material[0:32],

        server_to_client_key=material[32:64],

        client_nonce_prefix=material[64:68],

        server_nonce_prefix=material[68:72],
    )
