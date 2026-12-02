"""Adapt liboqs KEM operations to the common provider interface."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from providers.base_provider import BaseProvider
from providers.pqc import PQCProvider


class PQCAdapter(BaseProvider):

    def __init__(self, algorithm="ML-KEM-768"):

        self.algorithm = algorithm
        self.provider = PQCProvider(algorithm)

    def supported_algorithms(self):

        return self.provider.supported_algorithms()

    def is_implemented(self, algorithm):

        return self.provider.is_implemented(algorithm)

    def _derive_key(self, shared_secret):

        # Preserve compatibility with the original ML-KEM-768 path.
        if self.algorithm == "ML-KEM-768":
            return shared_secret

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=(
                "crypto-agility-pqc-v1:"
                + self.algorithm
            ).encode("utf-8"),
        ).derive(shared_secret)

    def client_start(self):

        public_key, key_handle = (
            self.provider.generate_keypair()
        )

        return public_key, key_handle

    def server_respond(self, client_share):

        ciphertext, shared_secret = (
            self.provider.encapsulate(client_share)
        )

        return ciphertext, self._derive_key(shared_secret)

    def client_finish(self, server_response, client_state):

        try:

            shared_secret = self.provider.decapsulate(
                server_response,
                client_state,
            )

            return self._derive_key(shared_secret)

        finally:
            self.cleanup(client_state)

    def cleanup(self, client_state):

        self.provider.close_keypair(client_state)
