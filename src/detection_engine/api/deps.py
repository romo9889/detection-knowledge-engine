"""Application state and dependency wiring.

One `AppState` object owns every long-lived component (knowledge store,
rule engine, assistant) and is attached to the FastAPI app. Routers reach
it through small `Depends` functions rather than importing globals, which
is what lets the test suite construct an app against an in-memory database
without patching anything.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from fastapi import Request

from detection_engine.ai.assistant import Assistant
from detection_engine.ai.llm import LLMClient, client_from_env
from detection_engine.ai.retriever import ContextRetriever
from detection_engine.knowledge.db import Database
from detection_engine.knowledge.repository import KnowledgeStore
from detection_engine.knowledge.seed import seed_knowledge_base
from detection_engine.rules.loader import RuleLoadError, load_rules
from detection_engine.rules.matcher import RuleEngine
from detection_engine.rules.schema import DetectionRule


@dataclass
class RuleSet:
    """The loaded rules plus whatever failed to load.

    Load errors are kept, not discarded: `GET /api/rules` reports them so a
    broken rule is visible in the UI instead of silently absent. A rule
    that fails to load is a detection gap, and a detection gap you cannot
    see is worse than one you can.
    """

    rules: list[DetectionRule]
    errors: list[RuleLoadError]
    engine: RuleEngine


class AppState:
    def __init__(
        self,
        store: KnowledgeStore,
        rules_dir: Path,
        data_dir: Path,
        llm: LLMClient | None = None,
    ) -> None:
        self.store = store
        self.rules_dir = rules_dir
        self.data_dir = data_dir
        self.ruleset = self._load_ruleset()
        self.llm = llm if llm is not None else client_from_env()
        self.assistant = Assistant(ContextRetriever(store), self.llm)

    def _load_ruleset(self) -> RuleSet:
        rules, errors = load_rules(self.rules_dir)
        return RuleSet(rules=rules, errors=errors, engine=RuleEngine(rules))

    def reload_rules(self) -> RuleSet:
        """Re-read the rules directory.

        A fresh `RuleEngine` is built rather than mutated, which also
        resets correlation windows. That is the correct behaviour for a
        rule change -- a window half-filled under the old thresholds would
        otherwise produce an alert that matches neither the old rule nor
        the new one.
        """
        self.ruleset = self._load_ruleset()
        return self.ruleset


def build_state(
    db_path: str | None = None,
    rules_dir: Path | None = None,
    data_dir: Path | None = None,
    llm: LLMClient | None = None,
    seed: bool = True,
) -> AppState:
    store = KnowledgeStore(Database(db_path or os.environ.get("KB_PATH", "data/knowledge.db")))
    if seed:
        seed_knowledge_base(store)
    return AppState(
        store=store,
        rules_dir=rules_dir or Path(os.environ.get("RULES_DIR", "rules")),
        data_dir=data_dir or Path(os.environ.get("DATA_DIR", "data/samples")),
        llm=llm,
    )


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.engine_state
    return state


def get_store(request: Request) -> KnowledgeStore:
    return get_state(request).store
