"""Threat classification and cryptographic dependency analysis."""

from core.security_events import SecurityEvent

from core.algorithm_registry import (
    get_algorithm,
    get_affected_algorithms,
    get_affected_family_algorithms,
    list_key_establishment_algorithms,
)


class ThreatManager:

    BLOCKING_EVENTS = frozenset({
        "ALGORITHM_DEPRECATION",
        "ALGORITHM_VULNERABILITY",
        "LIBRARY_VULNERABILITY",
        "ADMIN_PROHIBITION",
    })

    def identify_affected_algorithms(self, event):

        if event.target_type == "NONE":
            return []

        if event.target_type == "ALGORITHM":

            if get_algorithm(event.target) is None:
                raise ValueError(
                    f"Unknown algorithm: {event.target}"
                )

            return sorted(
                get_affected_algorithms(event.target)
            )

        if event.target_type == "ALGORITHM_FAMILY":

            affected = get_affected_family_algorithms(
                event.target
            )

            if not affected:
                raise ValueError(
                    f"Unknown algorithm family: {event.target}"
                )

            return sorted(affected)

        if event.target_type == "PROVIDER":

            affected = set()

            for algorithm in list_key_establishment_algorithms(
                implemented_only=False
            ):

                metadata = get_algorithm(algorithm)

                providers = {
                    item.strip()
                    for item in metadata["provider"].split("+")
                }

                if event.target in providers:

                    affected.update(
                        get_affected_algorithms(algorithm)
                    )

            if not affected:
                raise ValueError(
                    f"Unknown provider: {event.target}"
                )

            return sorted(affected)

        raise ValueError("Unsupported target type")

    def assess(
        self,
        event,
        *,
        authorized=False,
    ):

        if not isinstance(event, SecurityEvent):
            raise TypeError("Expected a SecurityEvent")

        result = {
            "event": event.to_dict(),
            "affected_algorithms": [],
            "authorized": authorized is True,
            "action": "LOG_ONLY",
            "policy_change_required": False,
        }

        # Internal events must not automatically disable
        # globally configured cryptographic mechanisms.
        if event.origin == "INTERNAL":

            result["action"] = "REJECT_CONNECTION"

            if event.event_type == "PROVIDER_FAILURE":
                result["action"] = "REJECT_AND_ALERT"

            return result

        # External events must arrive through an authorized
        # administrative or trusted advisory channel.
        if authorized is not True:

            result["action"] = "REJECT_UNTRUSTED_EVENT"

            return result

        if event.target_type != "NONE":

            result["affected_algorithms"] = (
                self.identify_affected_algorithms(event)
            )

        if event.event_type == "QUANTUM_RISK":

            result["action"] = "ALERT_AND_REVIEW_POLICY"

            return result

        if (
            event.event_type in self.BLOCKING_EVENTS
            and event.severity in ("HIGH", "CRITICAL")
            and result["affected_algorithms"]
        ):

            result["action"] = "DISABLE_AFFECTED_ALGORITHMS"
            result["policy_change_required"] = True

            return result

        result["action"] = "ALERT_ADMINISTRATOR"

        return result
