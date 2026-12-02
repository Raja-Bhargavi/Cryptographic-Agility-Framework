"""Tests for common provider network serialization."""

import pytest

from core.wire_codec import encode_share, decode_share


def test_binary_roundtrip():

    original = b"example-key-material"

    assert decode_share(
        encode_share(original)
    ) == original


def test_hybrid_roundtrip():

    original = {
        "classical_share": b"classical",
        "pqc_share": b"post-quantum",
    }

    assert decode_share(
        encode_share(original)
    ) == original


def test_nested_mapping_roundtrip():

    original = {
        "outer": {
            "inner": b"example",
        },
    }

    assert decode_share(
        encode_share(original)
    ) == original


def test_invalid_base64_rejected():

    with pytest.raises(ValueError):

        decode_share({
            "type": "bytes",
            "value": "!!!!",
        })


def test_unknown_share_type_rejected():

    with pytest.raises(ValueError):

        decode_share({
            "type": "unknown",
            "value": "test",
        })


def test_unsupported_input_rejected():

    with pytest.raises(ValueError):
        encode_share(123)


def test_oversized_binary_share_rejected():

    with pytest.raises(ValueError):

        decode_share({
            "type": "bytes",
            "value": "A" * 100001,
        })
