"""Serialization of provider key material for network communication."""

import base64


def encode_share(share):
    """Convert provider key material into JSON-compatible data."""

    if isinstance(share, bytes):

        return {
            "type": "bytes",
            "value": base64.b64encode(share).decode("ascii"),
        }

    if isinstance(share, dict):

        if not all(isinstance(key, str) for key in share):
            raise ValueError("Share keys must be strings")

        return {
            "type": "mapping",
            "value": {
                key: encode_share(value)
                for key, value in share.items()
            },
        }

    raise ValueError("Unsupported cryptographic share type")


def decode_share(encoded, depth=0):
    """Recover binary key material from its network representation."""

    if depth > 4:
        raise ValueError("Cryptographic share nesting is too deep")

    if not isinstance(encoded, dict):
        raise ValueError("Invalid encoded share")

    if set(encoded) != {"type", "value"}:
        raise ValueError("Invalid encoded share fields")

    share_type = encoded["type"]
    value = encoded["value"]

    if share_type == "bytes":

        if not isinstance(value, str):
            raise ValueError("Invalid binary share")

        if len(value) > 100000:
            raise ValueError("Encoded share exceeds size limit")

        return base64.b64decode(value, validate=True)

    if share_type == "mapping":

        if not isinstance(value, dict):
            raise ValueError("Invalid mapping share")

        if len(value) > 16:
            raise ValueError("Too many share fields")

        return {
            key: decode_share(item, depth + 1)
            for key, item in value.items()
        }

    raise ValueError(f"Unknown share type: {share_type}")
