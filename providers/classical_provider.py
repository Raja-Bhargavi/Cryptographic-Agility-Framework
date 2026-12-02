"""Generalized classical key-establishment provider."""

from cryptography.hazmat.primitives.asymmetric import (
    x25519,
    x448,
    ec,
)

from cryptography.hazmat.primitives import (
    hashes,
    serialization,
)

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from providers.base_provider import BaseProvider


class ClassicalProvider(BaseProvider):

    SUPPORTED_ALGORITHMS = (
        "X25519",
        "X448",
        "ECDH-P256",
        "ECDH-P384",
    )

    def __init__(self, algorithm="X25519"):

        if algorithm not in self.SUPPORTED_ALGORITHMS:
            raise ValueError(
                f"Unsupported classical algorithm: {algorithm}"
            )

        self.algorithm = algorithm

    def supported_algorithms(self):
        return list(self.SUPPORTED_ALGORITHMS)

    def is_implemented(self, algorithm):
        return algorithm in self.SUPPORTED_ALGORITHMS

    def _generate_private_key(self):

        if self.algorithm == "X25519":
            return x25519.X25519PrivateKey.generate()

        if self.algorithm == "X448":
            return x448.X448PrivateKey.generate()

        if self.algorithm == "ECDH-P256":
            return ec.generate_private_key(
                ec.SECP256R1()
            )

        if self.algorithm == "ECDH-P384":
            return ec.generate_private_key(
                ec.SECP384R1()
            )

        raise ValueError("Unsupported algorithm")

    def _serialize_public_key(self, public_key):

        if self.algorithm in ("X25519", "X448"):

            return public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )

        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def _deserialize_public_key(self, public_bytes):

        expected_lengths = {
            "X25519": 32,
            "X448": 56,
            "ECDH-P256": 65,
            "ECDH-P384": 97,
        }

        if len(public_bytes) != expected_lengths[self.algorithm]:
            raise ValueError(
                f"Invalid public key length for {self.algorithm}"
            )

        if self.algorithm == "X25519":

            return x25519.X25519PublicKey.from_public_bytes(
                public_bytes
            )

        if self.algorithm == "X448":

            return x448.X448PublicKey.from_public_bytes(
                public_bytes
            )

        if self.algorithm == "ECDH-P256":

            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(),
                public_bytes,
            )

        if self.algorithm == "ECDH-P384":

            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP384R1(),
                public_bytes,
            )

        raise ValueError("Unsupported algorithm")

    def _exchange(self, private_key, public_key):

        if self.algorithm in ("X25519", "X448"):
            return private_key.exchange(public_key)

        return private_key.exchange(
            ec.ECDH(),
            public_key,
        )

    def _derive_key(self, raw_secret):

        # Preserve the original X25519 derivation.
        if self.algorithm == "X25519":
            info = b"crypto-agility-demo-v1"

        else:
            info = (
                "crypto-agility-classical-v1:"
                + self.algorithm
            ).encode("utf-8")

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(raw_secret)

    def client_start(self):

        private_key = self._generate_private_key()

        public_key = self._serialize_public_key(
            private_key.public_key()
        )

        return public_key, private_key

    def server_respond(self, client_share):

        client_public_key = self._deserialize_public_key(
            client_share
        )

        server_private_key = self._generate_private_key()

        server_public_key = self._serialize_public_key(
            server_private_key.public_key()
        )

        raw_secret = self._exchange(
            server_private_key,
            client_public_key,
        )

        server_key = self._derive_key(raw_secret)

        return server_public_key, server_key

    def client_finish(self, server_response, client_state):

        server_public_key = self._deserialize_public_key(
            server_response
        )

        raw_secret = self._exchange(
            client_state,
            server_public_key,
        )

        return self._derive_key(raw_secret)

    def cleanup(self, client_state):
        # Python-managed classical key objects have no explicit
        # provider close operation. The caller must drop references.
        pass
