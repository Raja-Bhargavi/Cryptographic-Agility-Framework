"""Post-Quantum Cryptography provider using liboqs."""

import secrets

from providers.oqs_loader import load_oqs
from core.provider_errors import ProviderUnavailableError


class PQCProvider:

    name = "liboqs PQC Provider"

    SUPPORTED_ALGORITHMS = (
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "FrodoKEM-976-AES",
    )

    def __init__(self, algorithm="ML-KEM-768"):

        self.algorithm = algorithm

        if algorithm not in self.SUPPORTED_ALGORITHMS:

            raise ValueError(
                f"Unsupported PQC algorithm: {algorithm}"
            )

        self._oqs = load_oqs()

        if algorithm not in self._oqs.get_enabled_kem_mechanisms():

            raise ProviderUnavailableError(
                algorithm,
                "Algorithm is disabled in the installed liboqs build.",
            )

        self._key_contexts = {}

    def supported_algorithms(self):

        available = set(
            self._oqs.get_enabled_kem_mechanisms()
        )

        return [
            algorithm
            for algorithm in self.SUPPORTED_ALGORITHMS
            if algorithm in available
        ]

    def is_implemented(self, algorithm):

        return algorithm in self.supported_algorithms()

    def generate_keypair(self):

        kem = self._oqs.KeyEncapsulation(
            self.algorithm
        )

        try:

            public_key = kem.generate_keypair()

        except Exception:

            kem.__exit__(None, None, None)

            raise

        key_handle = secrets.token_urlsafe(24)

        self._key_contexts[key_handle] = kem

        return public_key, key_handle

    def encapsulate(self, public_key):

        self._validate_binary_input(
            public_key,
            "length_public_key",
        )

        with self._oqs.KeyEncapsulation(
            self.algorithm
        ) as kem:

            ciphertext, shared_secret = (
                kem.encap_secret(public_key)
            )

        return ciphertext, shared_secret

    def decapsulate(self, ciphertext, key_handle):

        self._validate_binary_input(
            ciphertext,
            "length_ciphertext",
        )

        if key_handle not in self._key_contexts:

            raise ValueError(
                "Invalid or expired private-key handle"
            )

        kem = self._key_contexts[key_handle]

        return kem.decap_secret(ciphertext)

    def close_keypair(self, key_handle):

        kem = self._key_contexts.pop(
            key_handle,
            None,
        )

        if kem is not None:

            kem.__exit__(None, None, None)

    def client_start(self):

        public_key, key_handle = (
            self.generate_keypair()
        )

        return {
            "public_key": public_key,
            "key_handle": key_handle,
        }

    def server_respond(self, client_public_key):

        ciphertext, shared_secret = (
            self.encapsulate(client_public_key)
        )

        return {
            "ciphertext": ciphertext,
            "shared_secret": shared_secret,
        }

    def client_finish(self, ciphertext, key_handle):

        try:

            return self.decapsulate(
                ciphertext,
                key_handle,
            )

        finally:

            self.close_keypair(key_handle)

    def _validate_binary_input(self, value, length_field):

        if not isinstance(value, bytes):

            raise ValueError(
                "Cryptographic input must be bytes"
            )

        with self._oqs.KeyEncapsulation(
            self.algorithm
        ) as kem:

            expected_length = kem.details[length_field]

        if len(value) != expected_length:

            raise ValueError(
                f"Invalid {length_field} for "
                f"{self.algorithm}: "
                f"expected {expected_length}, "
                f"got {len(value)}"
            )