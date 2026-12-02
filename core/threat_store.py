"""Persistent storage for authorized blocking advisories."""

import json
import sqlite3

from pathlib import Path
from contextlib import closing

from core.security_events import SecurityEvent
from core.threat_manager import ThreatManager


class ThreatStore:

    def __init__(self, path):

        self.path = Path(path)

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with closing(self._connect()) as connection:

            with connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    accepted_advisories (
                        event_id TEXT PRIMARY KEY,
                        event_json TEXT NOT NULL
                    )
                """)

    def _connect(self):

        return sqlite3.connect(
            str(self.path),
            timeout=10,
        )

    def save_event(self, event, *, authorized=False):

        assessment = ThreatManager().assess(
            event,
            authorized=authorized,
        )

        if not assessment["policy_change_required"]:

            raise ValueError(
                "Only authorized blocking advisories "
                "can be persisted."
            )

        payload = json.dumps(
            event.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )

        with closing(self._connect()) as connection:

            with connection:

                connection.execute(
                    "BEGIN IMMEDIATE"
                )

                existing = connection.execute(
                    """
                    SELECT event_json
                    FROM accepted_advisories
                    WHERE event_id = ?
                    """,
                    (event.event_id,),
                ).fetchone()

                if existing is not None:

                    if existing[0] != payload:

                        raise ValueError(
                            "Conflicting stored event ID"
                        )

                    return False

                connection.execute(
                    """
                    INSERT INTO accepted_advisories
                    (event_id, event_json)
                    VALUES (?, ?)
                    """,
                    (event.event_id, payload),
                )

        return True

    def load_events(self):

        with closing(self._connect()) as connection:

            rows = connection.execute(
                """
                SELECT event_json
                FROM accepted_advisories
                ORDER BY rowid
                """
            ).fetchall()

        return [
            SecurityEvent.from_dict(
                json.loads(row[0])
            )
            for row in rows
        ]

    def count(self):

        with closing(self._connect()) as connection:

            return connection.execute(
                """
                SELECT COUNT(*)
                FROM accepted_advisories
                """
            ).fetchone()[0]
