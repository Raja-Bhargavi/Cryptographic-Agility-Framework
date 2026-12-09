
"""Application-facing facade for the crypto-agility framework."""

from core.algorithm_registry import get_algorithm
from core.negotiation import negotiate

from providers.classical import x25519_shared_secret
from providers.pqc import PQCProvider
from providers.hybrid import HybridProvider

import hmac

from core.provider_manager import get_provider

from core.provider_health import (
    inspect_algorithm,
    provider_health_report,
    filter_runtime_capabilities,
)

from core.provider_errors import ProviderUnavailableError


class CryptoAPI:
    """Stable interface between applications and crypto providers."""

    def __init__(self):
        
        self._pqc_providers = {}
        self._hybrid_provider = None

    # -------------------------------------------------
    # 1. Algorithm negotiation
    # -------------------------------------------------

    def _get_hybrid_provider(self):

        if self._hybrid_provider is None:

            self._hybrid_provider = HybridProvider()

        return self._hybrid_provider

    def negotiate(
        self,
        client_capabilities,
        server_capabilities,
        policy,
        server_policy=None,
    ):

        client_available = self.get_runtime_capabilities(
            client_capabilities
        )

        server_available = self.get_runtime_capabilities(
            server_capabilities
        )

        return negotiate(
            client_available,
            server_available,
            policy,
            server_policy,
        )

    # -------------------------------------------------
    # 2. Algorithm information
    # -------------------------------------------------

    def algorithm_info(self, algorithm):
        """Retrieve algorithm metadata from the registry."""

        info = get_algorithm(algorithm)

        if info is None:
            raise ValueError(f"Unknown algorithm: {algorithm}")

        return info

    # -------------------------------------------------
    # 3. Classical cryptography
    # -------------------------------------------------

    def establish_classical_secret(self):
        """Perform a local X25519 key-agreement self-test."""

        return x25519_shared_secret()

    # -------------------------------------------------
    # 4. PQC provider management
    # -------------------------------------------------

    def _get_pqc_provider(self, algorithm="ML-KEM-768"):
        """Get or initialize the requested PQC provider."""

        if algorithm not in self._pqc_providers:

            provider = PQCProvider(algorithm)

            if not provider.is_implemented(algorithm):
                raise ValueError(
                    f"PQC algorithm not implemented: {algorithm}"
                )

            self._pqc_providers[algorithm] = provider

        return self._pqc_providers[algorithm]

    # -------------------------------------------------
    # 5. PQC key generation
    # -------------------------------------------------

    def generate_pqc_keypair(self, algorithm="ML-KEM-768"):
        """Generate a PQC public key and local private-key handle."""

        provider = self._get_pqc_provider(algorithm)

        return provider.generate_keypair()

    # -------------------------------------------------
    # 6. PQC encapsulation
    # -------------------------------------------------

    def encapsulate_pqc_secret(
        self,
        public_key,
        algorithm="ML-KEM-768"
    ):
        """Generate a ciphertext and shared secret."""

        provider = self._get_pqc_provider(algorithm)

        return provider.encapsulate(public_key)

    # -------------------------------------------------
    # 7. PQC decapsulation
    # -------------------------------------------------

    def decapsulate_pqc_secret(
        self,
        ciphertext,
        key_handle,
        algorithm="ML-KEM-768"
    ):
        """Recover the shared secret using the private-key handle."""

        provider = self._get_pqc_provider(algorithm)

        return provider.decapsulate(ciphertext, key_handle)

    # -------------------------------------------------
    # 8. Release private-key context
    # -------------------------------------------------

    def close_pqc_keypair(self, key_handle, algorithm="ML-KEM-768"):
        """Release the locally stored private-key context."""

        provider = self._get_pqc_provider(algorithm)

        provider.close_keypair(key_handle)

    
    def is_hybrid_supported(self):

        health = inspect_algorithm(
            "HYBRID-X25519-MLKEM768"
        )

        return health["available"]


    def start_hybrid_exchange(self):

        return self._get_hybrid_provider().client_start()


    def respond_to_hybrid_exchange(self, client_share):

        return self._get_hybrid_provider().server_respond(
            client_share
        )


    def finish_hybrid_exchange(
        self,
        server_response,
        client_state,
    ):

        return self._get_hybrid_provider().client_finish(
            server_response,
            client_state,
        )

    
    def establish_session(
        self,
        client_capabilities,
        server_capabilities,
        policy,
        server_policy=None,
    ):
        """Negotiate and execute a local two-peer key establishment."""

        negotiation_result = self.negotiate(
            client_capabilities,
            server_capabilities,
            policy,
            server_policy,
        )

        if negotiation_result["status"] != "SUCCESS":

            return {
                "status": "REJECTED",
                "negotiation": negotiation_result,
                "reason": "No cryptographic operation was executed.",
            }

        selected = negotiation_result["selected_algorithm"]

        metadata = self.algorithm_info(selected)

        if metadata["implementation"] != "implemented":

            return {
                "status": "EXECUTION_REJECTED",
                "negotiation": negotiation_result,
                "reason": f"{selected} is not implemented.",
            }

        client_provider = None
        client_state = None

        try:

            client_provider = get_provider(selected)
            server_provider = get_provider(selected)

            client_share, client_state = (
                client_provider.client_start()
            )

            server_response, server_key = (
                server_provider.server_respond(client_share)
            )

            client_key = client_provider.client_finish(
                server_response,
                client_state,
            )

            if not hmac.compare_digest(client_key, server_key):

                return {
                    "status": "EXECUTION_FAILED",
                    "negotiation": negotiation_result,
                    "reason": "Derived keys do not match.",
                }

            return {
                "status": "SUCCESS",
                "selected_algorithm": selected,
                "negotiation": negotiation_result,
                "execution": "SUCCESS",
                "key_length": len(client_key),
                "keys_match": True,
                "session_key": client_key,
            }

        except (ValueError, RuntimeError, TypeError, KeyError):

            return {
                "status": "EXECUTION_FAILED",
                "negotiation": negotiation_result,
                "reason": "Provider execution failed.",
            }

        finally:

            if client_provider is not None:
                if client_state is not None:
                    client_provider.cleanup(client_state)

    def get_provider_health(
        self,
        algorithms=None,
        *,
        self_test=False,
    ):

        return provider_health_report(
            algorithms,
            self_test=self_test,
        )


    def get_available_algorithms(self):

        report = self.get_provider_health()

        return [
            algorithm
            for algorithm, health in report.items()
            if health["available"]
        ]


    def get_runtime_capabilities(self, capabilities):

        return filter_runtime_capabilities(
            capabilities
        )