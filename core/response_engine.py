"""Threat-driven policy adaptation and migration planning."""

from copy import deepcopy

from core.threat_manager import ThreatManager
from core.threat_policy import adapt_policy
from core.policy_engine import validate_policy
from core.negotiation import negotiate


class ResponseEngine:

    def __init__(self, base_policy):

        validate_policy(base_policy)

        self.base_policy = deepcopy(base_policy)

        self.current_policy = deepcopy(base_policy)

        self.blocked_algorithms = set()

        self.processed_events = {}

        self.history = []

        self.threat_manager = ThreatManager()

    def process_event(
        self,
        event,
        *,
        authorized=False,
    ):

        assessment = self.threat_manager.assess(
            event,
            authorized=authorized,
        )

        # Never register an unauthorized advisory as an
        # accepted event.
        if assessment["action"] == "REJECT_UNTRUSTED_EVENT":

            self.history.append(deepcopy(assessment))

            return assessment

        event_data = event.to_dict()

        if event.event_id in self.processed_events:

            if (
                self.processed_events[event.event_id]
                != event_data
            ):
                raise ValueError(
                    "Conflicting event ID detected"
                )

            return {
                **assessment,
                "action": "DUPLICATE_EVENT_IGNORED",
                "policy_change_required": False,
            }

        if assessment["policy_change_required"]:

            proposed_blocks = (
                self.blocked_algorithms
                | set(assessment["affected_algorithms"])
            )

            adaptation = adapt_policy(
                self.base_policy,
                proposed_blocks,
            )

            self.blocked_algorithms = proposed_blocks

            self.current_policy = deepcopy(
                adaptation["updated_policy"]
            )

            assessment["policy_adaptation"] = adaptation

            assessment["blocked_algorithms"] = sorted(
                self.blocked_algorithms
            )

            if self.current_policy is None:

                assessment["action"] = (
                    "BLOCK_NEW_CONNECTIONS"
                )

            else:

                assessment["action"] = (
                    "RENEGOTIATE_NEW_CONNECTIONS"
                )

        self.processed_events[event.event_id] = (
            deepcopy(event_data)
        )

        self.history.append(deepcopy(assessment))

        return assessment

    def get_effective_policy(self):

        return deepcopy(self.current_policy)

    def get_blocked_algorithms(self):

        return sorted(self.blocked_algorithms)

    def get_history(self):

        return deepcopy(self.history)

    def plan_migration(
        self,
        client_capabilities,
        server_capabilities,
        server_policy,
        current_algorithm=None,
    ):

        if self.current_policy is None:

            return {
                "status": "REJECTED",
                "migration_status": "BLOCKED",
                "previous_algorithm": current_algorithm,
                "selected_algorithm": None,
                "reason": (
                    "No locally permitted algorithm remains."
                ),
            }

        negotiation = negotiate(
            client_capabilities,
            server_capabilities,
            self.current_policy,
            server_policy,
        )

        if negotiation["status"] != "SUCCESS":

            return {
                **negotiation,
                "migration_status": "BLOCKED",
                "previous_algorithm": current_algorithm,
            }

        selected = negotiation["selected_algorithm"]

        if current_algorithm is None:
            migration_status = "INITIAL_SELECTION"

        elif selected == current_algorithm:
            migration_status = "NO_CHANGE"

        else:
            migration_status = "MIGRATION_REQUIRED"

        return {
            **negotiation,
            "previous_algorithm": current_algorithm,
            "migration_status": migration_status,
            "migration_scope": "NEW_CONNECTIONS",
        }
