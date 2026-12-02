"""Configurable experimental hybrid key establishment."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core.algorithm_registry import get_algorithm

from providers.base_provider import BaseProvider
from providers.classical_provider import ClassicalProvider
from providers.pqc_adapter import PQCAdapter
from providers.hybrid import HybridProvider


class ConfigurableHybridProvider(BaseProvider):

    def __init__(self, algorithm):

        metadata = get_algorithm(algorithm)

        if metadata is None:
            raise ValueError(
                f"Unknown hybrid algorithm: {algorithm}"
            )

        if metadata["family"] != "hybrid":
            raise ValueError(
                f"Not a hybrid algorithm: {algorithm}"
            )

        self.algorithm = algorithm

        classical_algorithm, pqc_algorithm = (
            metadata["components"]
        )

        self.classical = ClassicalProvider(
            classical_algorithm
        )

        self.pqc = PQCAdapter(pqc_algorithm)

        # Preserve the original hybrid implementation.
        self.legacy = None

        if algorithm == "HYBRID-X25519-MLKEM768":
            self.legacy = HybridProvider()

    def _combine_keys(self, classical_key, pqc_key):

        combined = (
            len(classical_key).to_bytes(4, "big")
            + classical_key
            + len(pqc_key).to_bytes(4, "big")
            + pqc_key
        )

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=(
                "crypto-agility-hybrid-v2:"
                + self.algorithm
            ).encode("utf-8"),
        ).derive(combined)

    def client_start(self):

        if self.legacy is not None:
            return self.legacy.client_start()

        classical_share, classical_state = (
            self.classical.client_start()
        )

        try:

            pqc_share, pqc_state = self.pqc.client_start()

        except Exception:

            self.classical.cleanup(classical_state)
            raise

        client_share = {
            "classical_share": classical_share,
            "pqc_share": pqc_share,
        }

        client_state = {
            "classical_state": classical_state,
            "pqc_state": pqc_state,
        }

        return client_share, client_state

    def server_respond(self, client_share):

        if self.legacy is not None:
            return self.legacy.server_respond(client_share)

        classical_response, classical_key = (
            self.classical.server_respond(
                client_share["classical_share"]
            )
        )

        pqc_response, pqc_key = (
            self.pqc.server_respond(
                client_share["pqc_share"]
            )
        )

        server_key = self._combine_keys(
            classical_key,
            pqc_key,
        )

        server_response = {
            "classical_response": classical_response,
            "pqc_response": pqc_response,
        }

        return server_response, server_key

    def client_finish(self, server_response, client_state):

        try:

            if self.legacy is not None:

                return self.legacy.client_finish(
                    server_response,
                    client_state,
                )

            classical_key = self.classical.client_finish(
                server_response["classical_response"],
                client_state["classical_state"],
            )

            pqc_key = self.pqc.client_finish(
                server_response["pqc_response"],
                client_state["pqc_state"],
            )

            return self._combine_keys(
                classical_key,
                pqc_key,
            )

        finally:
            self.cleanup(client_state)

    def cleanup(self, client_state):

        if client_state is None:
            return

        if self.legacy is not None:

            self.legacy.pqc.close_keypair(
                client_state.pqc_key_handle
            )

            return

        self.classical.cleanup(
            client_state["classical_state"]
        )

        self.pqc.cleanup(
            client_state["pqc_state"]
        )
