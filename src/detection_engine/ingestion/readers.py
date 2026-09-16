"""Line-oriented ndjson readers for CloudTrail / K8s audit log files.

Two reading modes:

- `iter_ndjson`: a plain sync generator over a static/batch file. Nothing
  exotic -- a Python file object is already a lazy line iterator, so this
  never holds more than one line in memory regardless of file size. This
  is the "batch replay" mode used by tests and one-shot CLI runs.
- `follow_ndjson`: an async generator with `tail -f` semantics -- it reads
  whatever's currently on disk, then polls for lines appended after that,
  yielding them as they arrive, forever. This is what lets a log generator
  (Milestone 5's docker-compose service) and the engine run concurrently,
  with the engine reacting to events as they're written instead of
  waiting for the file to be "done" -- there is no "done" for an audit log.

Both are resilient to corrupted lines: a line that isn't valid JSON, or
JSON that doesn't validate against the source's Pydantic model, is
skipped and reported via `on_error` rather than raised. Same "one bad
record can't take down the pipeline" rule already enforced in the domain
models (Milestone 1, `extra="allow"`) and the rule loader (Milestone 2,
per-file error isolation) -- applied a third time, at the ingestion
boundary itself.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path

from pydantic import ValidationError

from detection_engine.models.cloudtrail import CloudTrailEvent
from detection_engine.models.common import LogSource, NormalizedEvent
from detection_engine.models.k8s_audit import K8sAuditEvent

ErrorHandler = Callable[[Path, int, str, Exception], None]

_PARSERS: dict[LogSource, type[CloudTrailEvent | K8sAuditEvent]] = {
    LogSource.AWS_CLOUDTRAIL: CloudTrailEvent,
    LogSource.K8S_AUDIT: K8sAuditEvent,
}


def _default_error_handler(path: Path, line_no: int, line: str, exc: Exception) -> None:
    print(f"[ingestion] skipping malformed record at {path}:{line_no}: {exc}")


def _parse_line(source: LogSource, line: str) -> NormalizedEvent:
    payload = json.loads(line)
    model = _PARSERS[source].model_validate(payload)
    return model.to_normalized()


def iter_ndjson(
    path: Path,
    source: LogSource,
    on_error: ErrorHandler = _default_error_handler,
) -> Iterator[NormalizedEvent]:
    """Batch-mode reader: yields every currently-present record once."""
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                yield _parse_line(source, line)
            except (json.JSONDecodeError, ValidationError) as exc:
                on_error(path, line_no, line, exc)


async def follow_ndjson(
    path: Path,
    source: LogSource,
    poll_interval: float = 0.5,
    on_error: ErrorHandler = _default_error_handler,
) -> AsyncIterator[NormalizedEvent]:
    """Streaming-mode reader: yields existing records, then keeps polling
    for lines appended after this call started, until the caller stops
    iterating (e.g. `break`s out of an `async for`, which cancels this
    generator via `aclose()`).

    `await asyncio.sleep(poll_interval)` at EOF is the load-bearing line:
    it yields control back to the event loop so sibling `follow_ndjson`
    tasks for *other* sources (see pipeline.py's fan-in) get scheduled
    instead of this one busy-waiting on a file that isn't a real async fd.
    """
    with path.open("r", encoding="utf-8") as handle:
        line_no = 0
        while True:
            raw_line = handle.readline()
            if not raw_line:
                await asyncio.sleep(poll_interval)
                continue
            line_no += 1
            line = raw_line.strip()
            if not line:
                continue
            try:
                yield _parse_line(source, line)
            except (json.JSONDecodeError, ValidationError) as exc:
                on_error(path, line_no, line, exc)
