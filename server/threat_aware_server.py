"""Threat-aware server for cryptographic agility."""

from server.server import run_server_once

from core.response_engine import ResponseEngine
from core.persistent_response_engine import PersistentResponseEngine

from core.internal_detector import detect_internal_event

from core.security_audit import (
    log_security_event,
    DEFAULT_LOG_PATH,
)

from core.provider_health import provider_health_report

class ThreatAwareServer:

    def __init__(
        self,
        capabilities,
        policy,
        log_path=DEFAULT_LOG_PATH,
        *, store_path=None,
    ):

        self.capabilities = list(capabilities)

        self.response_engine = (ResponseEngine(policy) if store_path is None else PersistentResponseEngine(policy, store_path))

        self.log_path = log_path

    def process_threat(
        self,
        event,
        *,
        authorized=False,
    ):

        assessment = (
            self.response_engine.process_event(
                event,
                authorized=authorized,
            )
        )

        log_security_event(
            event,
            assessment,
            self.log_path,
        )

        return assessment

    def get_effective_policy(self):

        return (
            self.response_engine
            .get_effective_policy()
        )

    def get_blocked_algorithms(self):

        return (
            self.response_engine
            .get_blocked_algorithms()
        )

    def get_runtime_health(self, *, self_test=False):

        return provider_health_report(
            self.capabilities,
            self_test=self_test,
        )

    def serve_once(self, host, port, *, application_handler=None, aeads=("AES-256-GCM", "CHACHA20-POLY1305")):

        policy = self.get_effective_policy()

        if policy is None:

            return {
                "status": "REJECTED",
                "reason": (
                    "Server security policy permits "
                    "no remaining algorithms."
                ),
            }

        blocked = set(
            self.get_blocked_algorithms()
        )

        capabilities = [
            algorithm
            for algorithm in self.capabilities
            if algorithm not in blocked
            and algorithm in policy["allowed"]
        ]

        if not capabilities:

            return {
                "status": "REJECTED",
                "reason": (
                    "No usable server capability remains."
                ),
            }

        options = {}
        if application_handler is not None:
            permitted = [a for a in aeads if a not in blocked]
            if not permitted:
                return {"status": "REJECTED", "reason": "No permitted AEAD remains"}
            options = {"application_handler": application_handler, "aeads": permitted}

        try:

            result = run_server_once(
                host,
                port,
                capabilities,
                policy,
                **options,
            )

        except (ConnectionError, OSError):

            return {
                "status": "FAILED",
                "reason": "Network connection failed.",
            }

        except (ValueError, KeyError, TypeError):

            result = {
                "status": "FAILED",
                "security_event": (
                    "INVALID_NETWORK_MESSAGE"
                ),
                "reason": (
                    "Protocol or message validation failed."
                ),
            }

        except RuntimeError:

            result = {
                "status": "FAILED",
                "security_event": "PROVIDER_FAILURE",
                "reason": (
                    "Local cryptographic or "
                    "configuration failure."
                ),
            }

        event = detect_internal_event(
            result,
            source="TCP_SERVER",
        )

        if event is not None:

            self.process_threat(event)

        return result
