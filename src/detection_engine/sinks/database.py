"""Alert sink that persists to the knowledge database.

This is the join between the streaming engine and everything above it: the
pipeline keeps emitting alerts exactly as before, but they now land
somewhere the API can read, which is what makes the dashboard show live
detections rather than a separate batch of them.

It implements the same `Callable[[Alert], None]` shape as `console_sink`,
so `run_pipeline` needed no change to accept it -- the sink interface
chosen back in Milestone 3 is what made this a ten-line addition.
"""

from __future__ import annotations

from detection_engine.knowledge.repository import KnowledgeStore
from detection_engine.models.alert import Alert


class DatabaseSink:
    """Writes each alert into the knowledge store.

    Persistence failures are logged and swallowed rather than raised. A
    detection pipeline that dies because its *output* store is briefly
    unavailable turns a storage problem into a blind spot, which is the
    worse of the two failures -- so the engine keeps evaluating and the
    error is surfaced on stdout.
    """

    def __init__(self, store: KnowledgeStore, echo: bool = True) -> None:
        self._store = store
        self._echo = echo

    def __call__(self, alert: Alert) -> None:
        try:
            self._store.alerts.save(alert)
        except Exception as exc:  # noqa: BLE001 - see docstring
            print(f"[sink] failed to persist alert {alert.alert_id}: {exc}")
        if self._echo:
            print(
                f"[alert] {alert.severity.value.upper():8} {alert.rule_id} "
                f"actor={alert.matched_event.actor} action={alert.matched_event.action}"
            )
