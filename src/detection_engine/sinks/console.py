"""Minimal alert sink: pretty-print to stdout.

Stands in for the richer sinks (file, webhook) planned for Milestone 5.
The interface those will also implement -- `Callable[[Alert], ...]` -- is
already what `pipeline.run_pipeline` expects, so adding a new sink later
needs no change to the pipeline itself.
"""

from __future__ import annotations

from detection_engine.models.alert import Alert


def console_sink(alert: Alert) -> None:
    print(alert.model_dump_json(indent=2))
