"""Standardized security events for the cryptographic agility framework."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from uuid import uuid4


INTERNAL_EVENT_TYPES = frozenset({
    "AUTHENTICATION_FAILURE",
    "INVALID_KEY_EXCHANGE",
    "TRANSCRIPT_TAMPERING",
    "KEY_CONFIRMATION_FAILURE",
    "REPLAY_DETECTED",
    "PROVIDER_FAILURE",
    "INVALID_NETWORK_MESSAGE",
})


EXTERNAL_EVENT_TYPES = frozenset({
    "ALGORITHM_DEPRECATION",
    "ALGORITHM_VULNERABILITY",
    "LIBRARY_VULNERABILITY",
    "QUANTUM_RISK",
    "ADMIN_PROHIBITION",
    "SECURITY_ADVISORY",
})


VALID_SEVERITIES = frozenset({
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
})


VALID_TARGET_TYPES = frozenset({
    "NONE",
    "ALGORITHM",
    "ALGORITHM_FAMILY",
    "PROVIDER",
})


@dataclass(frozen=True)
class SecurityEvent:

    event_type: str
    severity: str
    source: str
    description: str

    target_type: str = "NONE"
    target: str = ""

    event_id: str = field(
        default_factory=lambda: str(uuid4())
    )

    timestamp: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def __post_init__(self):

        valid_types = (
            INTERNAL_EVENT_TYPES
            | EXTERNAL_EVENT_TYPES
        )

        if self.event_type not in valid_types:
            raise ValueError(
                f"Unknown event type: {self.event_type}"
            )

        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity: {self.severity}"
            )

        if self.target_type not in VALID_TARGET_TYPES:
            raise ValueError(
                f"Invalid target type: {self.target_type}"
            )

        for name in (
            "source",
            "description",
            "event_id",
            "timestamp",
        ):
            value = getattr(self, name)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"{name} must be a nonempty string"
                )

        if not isinstance(self.target, str):
            raise ValueError("Target must be a string")

        if self.target_type != "NONE" and not self.target.strip():
            raise ValueError(
                "A target is required for this target type"
            )

        if self.target_type == "NONE" and self.target:
            raise ValueError(
                "Unexpected target for target type NONE"
            )

    @property
    def origin(self):

        if self.event_type in INTERNAL_EVENT_TYPES:
            return "INTERNAL"

        return "EXTERNAL"

    def to_dict(self):

        return {
            **asdict(self),
            "origin": self.origin,
        }

    @classmethod
    def from_dict(cls, data):

        if not isinstance(data, dict):
            raise ValueError("Event must be a dictionary")

        values = dict(data)

        claimed_origin = values.pop("origin", None)

        event = cls(**values)

        if (
            claimed_origin is not None
            and claimed_origin != event.origin
        ):
            raise ValueError("Event origin mismatch")

        return event
