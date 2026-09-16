"""Fan-in multiple concurrently-followed log sources into a single
NormalizedEvent stream, and drive them through the RuleEngine to a sink.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

from detection_engine.ingestion.readers import follow_ndjson
from detection_engine.models.alert import Alert
from detection_engine.models.common import LogSource, NormalizedEvent
from detection_engine.rules.matcher import RuleEngine

AlertSink = Callable[[Alert], Awaitable[None] | None]
"""Sinks may be sync (e.g. the Milestone 3 console sink) or async (e.g. a
future webhook sink) -- run_pipeline awaits the result only if it's
actually awaitable, so adding an async sink later needs no change here."""


async def _pump(source: AsyncIterator[NormalizedEvent], queue: asyncio.Queue[NormalizedEvent]) -> None:
    async for event in source:
        await queue.put(event)


async def merge_streams(
    sources: dict[LogSource, Path], poll_interval: float = 0.5
) -> AsyncIterator[NormalizedEvent]:
    """Interleave events from multiple concurrently-followed log files.

    Ordering caveat, stated plainly: events are yielded in the order they
    are *read* across sources, which is a function of I/O readiness and
    poll timing -- NOT a global merge-sort by `event.timestamp`. Two
    sources with clock-synchronized events can still interleave "out of
    order" here. Downstream state (SlidingWindowStore) is built to
    tolerate exactly this, which is why fixing that tolerance had to
    happen before this fan-in was worth writing.
    """
    queue: asyncio.Queue[NormalizedEvent] = asyncio.Queue()
    tasks = [
        asyncio.create_task(_pump(follow_ndjson(path, source, poll_interval), queue))
        for source, path in sources.items()
    ]
    try:
        while True:
            yield await queue.get()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def run_pipeline(
    sources: dict[LogSource, Path],
    engine: RuleEngine,
    sink: AlertSink,
    poll_interval: float = 0.5,
) -> None:
    async for event in merge_streams(sources, poll_interval):
        for alert in engine.evaluate(event):
            maybe_awaitable = sink(alert)
            if maybe_awaitable is not None:
                await maybe_awaitable
