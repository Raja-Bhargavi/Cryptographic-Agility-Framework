"""Load simulated external security advisories."""

import json
from pathlib import Path

from core.security_events import SecurityEvent


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_ADVISORY_PATH = (
    PROJECT_ROOT
    / "threats"
    / "simulated_advisories.json"
)


def load_advisories(
    path=DEFAULT_ADVISORY_PATH,
):

    path = Path(path)

    with path.open(
        "r",
        encoding="utf-8",
    ) as file:

        data = json.load(file)

    if not isinstance(data, list):

        raise ValueError(
            "Advisory file must contain a JSON list"
        )

    events = []
    event_ids = set()

    for item in data:

        if not isinstance(item, dict):

            raise ValueError(
                "Invalid advisory record"
            )

        if not item.get("event_id"):

            raise ValueError(
                "Advisory requires a stable event ID"
            )

        # A stable timestamp ensures that reloading the
        # same simulated advisory remains idempotent.
        item = dict(item)

        item.setdefault(
            "timestamp",
            "2026-01-01T00:00:00+00:00",
        )

        event = SecurityEvent.from_dict(item)

        if event.origin != "EXTERNAL":

            raise ValueError(
                "Advisory must be an external event"
            )

        if event.event_id in event_ids:

            raise ValueError(
                "Duplicate advisory ID"
            )

        event_ids.add(event.event_id)

        events.append(event)

    return events


def get_advisory(
    event_id,
    path=DEFAULT_ADVISORY_PATH,
):

    for event in load_advisories(path):

        if event.event_id == event_id:

            return event

    raise ValueError(
        f"Advisory not found: {event_id}"
    )
