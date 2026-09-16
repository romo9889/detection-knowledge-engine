"""Generic, lateness-tolerant sliding window store for stateful correlation.

Fixes the ordering assumption flagged as a known limitation in Milestone
2's original `CorrelationTracker`: that tracker only ever evicted from the
front of a deque, which quietly produces the wrong window contents once
events can arrive out of order -- realistic for multi-region CloudTrail
delivery, retried deliveries, or clock skew across K8s API server
replicas, and unavoidable once events are merged from multiple
concurrently-polled sources (see ingestion/pipeline.py).

The model is a scaled-down version of the watermark concept used in
stream processors like Flink/Beam: track, per group key, the latest
timestamp seen so far (the "watermark"), and define "late" as more than
`max_lateness_seconds` behind it. Late events are counted for
observability but excluded from the live aggregate, rather than silently
corrupting eviction. This is a policy choice: the alternative
(retroactively reopening and recomputing an already-closed window) is far
more expensive and not justified at this project's scale.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any


@dataclass(frozen=True)
class WindowResult:
    values: list[Any]
    """Every value currently live in the window for this group key,
    in timestamp order, after applying this call's insert/evict."""
    late_event_count: int
    """Cumulative count of events rejected as too-late for this group
    key. Non-zero is a signal worth surfacing in alert context: it means
    the correlation count may be an undercount relative to true event
    order, which matters when tuning `gte` thresholds."""


class SlidingWindowStore:
    """Tracks, per group key, the values seen within the trailing
    `window_seconds`, tolerant of a bounded amount of out-of-order
    arrival.

    Complexity note: insertion uses `bisect.insort`, which is O(log n) to
    find the position but O(n) to shift the underlying list -- and
    eviction is O(k) for k expired entries. For this project's event
    volumes (a handful of correlated events per actor within a few
    minutes) that's effectively O(1) in practice. Swapping the list for a
    balanced structure (e.g. `sortedcontainers.SortedList`) would help at
    high per-key throughput; not done here because it would be optimizing
    against data this project doesn't have.
    """

    def __init__(self, window_seconds: int, max_lateness_seconds: int = 30) -> None:
        self._window = timedelta(seconds=window_seconds)
        self._max_lateness = timedelta(seconds=max_lateness_seconds)
        self._entries: dict[str, list[tuple[datetime, Any]]] = {}
        self._watermarks: dict[str, datetime] = {}
        self._late_event_counts: dict[str, int] = {}

    def add(self, group_key: str, timestamp: datetime, value: Any) -> WindowResult:
        watermark = self._watermarks.get(group_key)

        if watermark is not None and timestamp < watermark - self._max_lateness:
            self._late_event_counts[group_key] = self._late_event_counts.get(group_key, 0) + 1
            current = [v for _, v in self._entries.get(group_key, [])]
            return WindowResult(values=current, late_event_count=self._late_event_counts[group_key])

        entries = self._entries.setdefault(group_key, [])
        bisect.insort(entries, (timestamp, value), key=lambda pair: pair[0])
        self._watermarks[group_key] = max(watermark, timestamp) if watermark else timestamp

        cutoff = self._watermarks[group_key] - self._window
        first_live = bisect.bisect_left(entries, cutoff, key=lambda pair: pair[0])
        del entries[:first_live]

        return WindowResult(
            values=[v for _, v in entries],
            late_event_count=self._late_event_counts.get(group_key, 0),
        )
