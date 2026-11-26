"""Container/CLI entrypoint: `python -m detection_engine` runs the
streaming pipeline against ndjson files under DATA_DIR.

Alerts go to stdout and, unless KB_PATH is empty, into the knowledge
database -- which is the same file the API process reads, so a detection
made here appears on the dashboard without the two processes talking to
each other directly. SQLite in WAL mode supports exactly this one-writer /
many-reader pattern, which is why the storage choice and the process
layout fit together.

Configuration is via environment variables rather than argparse flags:
this is designed to run inside a container, where env vars (docker-compose
`environment:`) are the natural configuration surface -- there's no
interactive terminal to pass flags to.
"""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from detection_engine.ingestion.pipeline import run_pipeline
from detection_engine.models.common import LogSource
from detection_engine.rules.loader import load_rules
from detection_engine.rules.matcher import RuleEngine
from detection_engine.sinks.console import console_sink
from detection_engine.sinks.database import DatabaseSink


def _wait_for_source_files(
    sources: dict[LogSource, Path], retries: int = 15, delay_seconds: float = 1.0
) -> None:
    """`docker-compose depends_on` only waits for the log-generator
    *container* to start, not for its process to have actually created
    the shared ndjson files yet -- a real startup-ordering race, not a
    hypothetical one (caught by actually running this stack: see the
    Milestone 5 write-up).

    Only creates a file if it's genuinely missing; an already-existing
    file is left untouched. This matters because the engine only ever
    needs *read* access to these files (`follow_ndjson` opens them "r"),
    and the log-generator's container runs as root, so files it already
    created are root-owned, world-readable, but NOT world-writable --
    calling `touch()` on an existing file still requires write access
    (it updates mtime via `os.utime`, falling back to an O_WRONLY open),
    which a non-root reader neither has nor should need. Retrying is only
    for the case where the file doesn't exist yet at all.
    """
    last_error: PermissionError | None = None
    for attempt in range(1, retries + 1):
        try:
            for path in sources.values():
                if not path.exists():
                    path.touch(exist_ok=True)
            return
        except PermissionError as exc:
            last_error = exc
            print(f"[engine] source file not creatable yet (attempt {attempt}/{retries}): {exc}")
            time.sleep(delay_seconds)
    raise RuntimeError("source files never became available") from last_error


def _build_sink() -> object:
    """Choose the alert sink from the environment.

    Defaults to persisting, because an alert that only ever reached stdout
    cannot be triaged, assigned a phase, or learned from -- the entire
    knowledge layer depends on alerts being durable. `KB_PATH=""` opts back
    out to the original stdout-only behaviour for a pure-pipeline demo.
    """
    kb_path = os.environ.get("KB_PATH", "/app/data/knowledge.db")
    if not kb_path:
        return console_sink

    from detection_engine.knowledge.db import Database
    from detection_engine.knowledge.repository import KnowledgeStore
    from detection_engine.knowledge.seed import seed_knowledge_base

    store = KnowledgeStore(Database(kb_path))
    seed_knowledge_base(store)
    print(f"[engine] persisting alerts to {kb_path}")
    return DatabaseSink(store)


def main() -> None:
    rules_dir = Path(os.environ.get("RULES_DIR", "/app/rules"))
    data_dir = Path(os.environ.get("DATA_DIR", "/app/data/samples"))
    poll_interval = float(os.environ.get("POLL_INTERVAL_SECONDS", "1.0"))

    rules, errors = load_rules(rules_dir)
    for error in errors:
        print(f"[rules] failed to load {error.path}: {error.message}")
    print(f"[rules] loaded {len(rules)} rule(s) from {rules_dir}")

    data_dir.mkdir(parents=True, exist_ok=True)
    sources = {
        LogSource.AWS_CLOUDTRAIL: data_dir / "cloudtrail.ndjson",
        LogSource.K8S_AUDIT: data_dir / "k8s_audit.ndjson",
    }
    _wait_for_source_files(sources)

    engine = RuleEngine(rules)
    sink = _build_sink()
    print(f"[engine] tailing {[str(p) for p in sources.values()]} (poll={poll_interval}s)")
    asyncio.run(run_pipeline(sources, engine, sink, poll_interval))  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
