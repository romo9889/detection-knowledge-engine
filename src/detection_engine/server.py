"""Entrypoint for the API + frontend: `python -m detection_engine.server`.

Runs the FastAPI control plane and serves the local web UI. Configuration
is by environment variable, matching the streaming engine's entrypoint, so
both processes are configured the same way inside or outside Docker:

    KB_PATH               path to the knowledge SQLite file
    RULES_DIR             directory of detection rule YAML
    DATA_DIR              directory holding the ndjson log files
    API_HOST / API_PORT   bind address
    AI_ENABLED            "false" forces the no-model template summariser
    OLLAMA_HOST / OLLAMA_MODEL
    ACTIONS_DRY_RUN       "false" to really execute remediation commands
"""

from __future__ import annotations

import os
from pathlib import Path

import uvicorn

from detection_engine.api.app import create_app
from detection_engine.api.deps import build_state


def main() -> None:
    state = build_state(
        db_path=os.environ.get("KB_PATH", "data/knowledge.db"),
        rules_dir=Path(os.environ.get("RULES_DIR", "rules")),
        data_dir=Path(os.environ.get("DATA_DIR", "data/samples")),
    )
    app = create_app(state)

    host = os.environ.get("API_HOST", "127.0.0.1")
    port = int(os.environ.get("API_PORT", "8000"))
    print(f"[api] rules={len(state.ruleset.rules)} ai={state.llm.name}")
    print(f"[api] dashboard  http://{host}:{port}/")
    print(f"[api] API docs   http://{host}:{port}/docs")
    uvicorn.run(app, host=host, port=port, log_level=os.environ.get("LOG_LEVEL", "info"))


if __name__ == "__main__":
    main()
