"""Common authenticated encryption provider."""

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    ChaCha20Poly1305,
)


class SymmetricProvider:

    SUPPORTED_ALGORITHMS = (
        "AES-256-GCM",
        "CHACHA20-POLY1305",
    )

    KEY_LENGTH = 32

    NONCE_LENGTH = 12

    TAG_LENGTH = 16

    def __init__(self, algorithm, key):

        if algorithm not in self.SUPPORTED_ALGORITHMS:

            raise ValueError(
                f"Unsupported AEAD algorithm: {algorithm}"
            )

        if (
            not isinstance(key, bytes)
            or len(key) != self.KEY_LENGTH
        ):

            raise ValueError(
                "Encryption key must contain 32 bytes"
            )

        self.algorithm = algorithm

        if algorithm == "AES-256-GCM":

            self._cipher = AESGCM(key)

        else:

            self._cipher = ChaCha20Poly1305(key)

    @classmethod
    def supported_algorithms(cls):

        return list(cls.SUPPORTED_ALGORITHMS)

    def encrypt(
        self,
        nonce,
        plaintext,
        associated_data=b"",
    ):

        self._validate_nonce(nonce)

        if not isinstance(plaintext, bytes):

            raise TypeError(
                "Plaintext must be bytes"
            )

        return self._cipher.encrypt(
            nonce,
            plaintext,
            associated_data,
        )

    def decrypt(
        self,
        nonce,
        ciphertext,
        associated_data=b"",
    ):

        self._validate_nonce(nonce)

        if not isinstance(ciphertext, bytes):

            raise TypeError(
                "Ciphertext must be bytes"
            )

        return self._cipher.decrypt(
            nonce,
            ciphertext,
            associated_data,
        )

    def _validate_nonce(self, nonce):

        if (
            not isinstance(nonce, bytes)
            or len(nonce) != self.NONCE_LENGTH
        ):

            raise ValueError(
                "Nonce must contain 12 bytes"
            )

