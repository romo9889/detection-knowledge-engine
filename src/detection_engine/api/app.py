"""FastAPI application factory.

`create_app` takes an optional pre-built `AppState`, which is what lets the
test suite run the entire API against an in-memory database and a stub LLM
without monkeypatching or network access.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from detection_engine.actions.registry import dry_run_enabled
from detection_engine.api.deps import AppState, build_state
from detection_engine.api.routers import actions, alerts, assistant, knowledge, rules

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

DESCRIPTION = """
Local Detection & Knowledge Engine.

**Deterministic detection.** Alerts come from YAML rules evaluated by a
hand-written matcher. No model participates in the decision.

**Knowledge layer.** Each alert is mapped to an incident-response phase and
joined to its playbook by `rule_id`.

**AI assistant.** Reads the alert and retrieved documents, writes a summary
with citations. It cannot decide, edit rules, or execute anything.

**Human-in-the-loop.** Remediation runs only through `/api/actions/{name}`,
which requires an explicit confirmation and records who pressed the button.

Set `X-User-Role: knowledge_giver` to author rules, playbooks and contacts.
"""


def create_app(state: AppState | None = None) -> FastAPI:
    app = FastAPI(
        title="Detection & Knowledge Engine",
        description=DESCRIPTION,
        version="0.2.0",
    )
    app.state.engine_state = state if state is not None else build_state()

    app.include_router(alerts.router)
    app.include_router(rules.router)
    app.include_router(knowledge.router)
    app.include_router(assistant.router)
    app.include_router(actions.router)

    @app.get("/api/health", tags=["meta"])
    def health() -> dict[str, Any]:
        current: AppState = app.state.engine_state
        return {
            "status": "ok",
            "rules_loaded": len(current.ruleset.rules),
            "rule_load_errors": len(current.ruleset.errors),
            "ai_model": current.llm.name,
            "ai_available": current.llm.available(),
            "actions_dry_run": dry_run_enabled(),
        }

    @app.get("/api/architecture", tags=["meta"])
    def architecture() -> dict[str, Any]:
        """The architecture's guarantees, served as data.

        Exists so the frontend can render the safety boundary from the
        backend's own description of itself instead of restating it in
        hand-written HTML that could drift out of date.
        """
        return {
            "layers": [
                {
                    "id": "detection",
                    "name": "Deterministic Detection",
                    "decides": True,
                    "components": ["ingestion", "models", "rules", "state", "sinks"],
                },
                {
                    "id": "api",
                    "name": "API Control Plane",
                    "decides": False,
                    "components": ["alerts", "rules", "knowledge", "assistant", "actions"],
                },
                {
                    "id": "knowledge",
                    "name": "Knowledge Management",
                    "decides": False,
                    "components": ["playbooks", "phases", "contacts", "articles", "incidents"],
                },
                {
                    "id": "ai",
                    "name": "AI Assistant (RAG)",
                    "decides": False,
                    "components": ["retriever", "llm", "assistant"],
                },
            ],
            "invariants": [
                "detection decisions are made only by the deterministic rule engine",
                "the AI layer has read access to alerts and the knowledge base, and no write access",
                "remediation executes only from a closed registry, triggered by an authenticated human",
                "every executed action is recorded in an append-only log",
            ],
        }

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app
