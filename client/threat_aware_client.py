"""Threat-aware client for dynamic cryptographic migration."""

from client.client import request_negotiation

from core.response_engine import ResponseEngine
from core.persistent_response_engine import PersistentResponseEngine

from core.internal_detector import detect_internal_event

from core.security_audit import (
    log_security_event,
    log_migration,
    DEFAULT_LOG_PATH,
)

from core.provider_health import provider_health_report

class ThreatAwareClient:

    def __init__(
        self,
        capabilities,
        policy,
        log_path=DEFAULT_LOG_PATH,
        *, store_path=None,
    ):

        self.capabilities = list(capabilities)

        self.response_engine = (ResponseEngine(policy) if store_path is None else PersistentResponseEngine(policy, store_path))

        self.current_algorithm = None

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

    def connect(self, host, port, *, application_data=None, aeads=("AES-256-GCM", "CHACHA20-POLY1305")):

        policy = self.get_effective_policy()

        previous = self.current_algorithm

        if policy is None:

            result = {
                "status": "REJECTED",
                "migration_status": "BLOCKED",
                "previous_algorithm": previous,
                "selected_algorithm": None,
                "reason": (
                    "No locally permitted "
                    "algorithm remains."
                ),
            }

            log_migration(
                result,
                self.log_path,
            )

            return result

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

            result = {
                "status": "REJECTED",
                "migration_status": "BLOCKED",
                "previous_algorithm": previous,
                "selected_algorithm": None,
                "reason": (
                    "No usable local capability remains."
                ),
            }

            log_migration(
                result,
                self.log_path,
            )

            return result

        options = {}
        if application_data is not None:
            permitted = [a for a in aeads if a not in blocked]
            if not permitted:
                return {"status": "REJECTED", "reason": "No permitted AEAD remains"}
            options = {"application_data": application_data, "aeads": permitted}

        try:

            result = request_negotiation(
                host,
                port,
                capabilities,
                policy,
                **options,
            )

        except ConnectionRefusedError:

            # Allow the caller to handle server startup
            # retries without changing security policy.
            raise

        except (ConnectionError, OSError):

            result = {
                "status": "FAILED",
                "reason": "Network connection failed.",
            }

            # A network failure alone does not establish
            # the existence of a security attack.
            return {
                **result,
                "migration_status": "FAILED",
                "previous_algorithm": previous,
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
            source="TCP_CLIENT",
        )

        if event is not None:

            self.process_threat(event)

        if (
            result.get("status") == "SUCCESS"
            and result.get("key_confirmation")
            == "SUCCESS"
        ):

            selected = result["selected_algorithm"]

            if selected not in capabilities:

                result = {
                    "status": "FAILED",
                    "migration_status": "FAILED",
                    "reason": (
                        "Selected algorithm violates "
                        "effective security policy."
                    ),
                }

                log_migration(
                    result,
                    self.log_path,
                )

                return result

            self.current_algorithm = selected

            if previous is None:

                migration_status = (
                    "INITIAL_SELECTION"
                )

            elif previous == selected:

                migration_status = "NO_CHANGE"

            else:

                migration_status = "MIGRATED"

        elif result.get("status") == "REJECTED":

            migration_status = "BLOCKED"

        else:

            migration_status = "FAILED"

        result = {
            **result,
            "previous_algorithm": previous,
            "migration_status": migration_status,
            "migration_scope": "NEW_CONNECTIONS",
        }

        log_migration(
            {k: v for k, v in result.items() if k != "application_response"},
            self.log_path,
        )

        return result
