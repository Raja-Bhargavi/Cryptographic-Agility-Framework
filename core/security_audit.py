"""Audit logging for cryptographic security events."""

import json
from pathlib import Path
from datetime import datetime, timezone
from threading import Lock


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_LOG_PATH = (
    PROJECT_ROOT / "logs" / "security_audit.jsonl"
)

_LOG_LOCK = Lock()


def log_security_event(
    event,
    assessment,
    log_path=DEFAULT_LOG_PATH,
):

    path = Path(log_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    record = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "record_type": "SECURITY_EVENT",

        "event": event.to_dict(),

        "assessment": assessment,
    }

    with _LOG_LOCK:

        with path.open(
            "a",
            encoding="utf-8",
        ) as file:

            file.write(
                json.dumps(record) + "\n"
            )

    return record


def log_migration(
    result,
    log_path=DEFAULT_LOG_PATH,
):

    path = Path(log_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    record = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "record_type": "MIGRATION",

        "result": result,
    }

    with _LOG_LOCK:

        with path.open(
            "a",
            encoding="utf-8",
        ) as file:

            file.write(
                json.dumps(record) + "\n"
            )

    return record


def read_security_audit(
    log_path=DEFAULT_LOG_PATH,
):

    path = Path(log_path)

    if not path.exists():
        return []

    with _LOG_LOCK:

        with path.open(
            "r",
            encoding="utf-8",
        ) as file:

            return [
                json.loads(line)
                for line in file
                if line.strip()
            ]
