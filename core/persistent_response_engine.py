"""Response engine with persistent threat restrictions."""

from core.response_engine import ResponseEngine
from core.threat_store import ThreatStore


class PersistentResponseEngine(ResponseEngine):

    def __init__(self, base_policy, store_path):

        super().__init__(base_policy)

        self.store = ThreatStore(store_path)

        self.restore_restrictions()

    def restore_restrictions(self):

        for event in self.store.load_events():

            assessment = self.threat_manager.assess(
                event,
                authorized=True,
            )

            if not assessment["policy_change_required"]:

                raise RuntimeError(
                    "Stored advisory is no longer "
                    "recognized as a blocking event."
                )

            super().process_event(
                event,
                authorized=True,
            )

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

        if assessment["policy_change_required"]:

            # Persist the restriction before applying
            # it to the in-memory policy.

            self.store.save_event(
                event,
                authorized=authorized,
            )

        return super().process_event(
            event,
            authorized=authorized,
        )
