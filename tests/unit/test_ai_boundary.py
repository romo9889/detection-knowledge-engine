"""The architecture's central claim, asserted mechanically.

Every other test checks that a feature works. These check that a
*capability is absent* -- that the AI layer cannot decide, cannot write,
and cannot execute. Those properties are easy to state in a README and
easy to break in a refactor six months later, so they are pinned here:
the import graph is walked, not trusted.

If someone later adds `from detection_engine.actions import ...` to the
assistant, this file fails and says exactly why.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

AI_PACKAGE = Path(__file__).resolve().parents[2] / "src" / "detection_engine" / "ai"

FORBIDDEN_IMPORTS = {
    "detection_engine.actions": "the AI layer must not be able to execute remediation",
    "subprocess": "the AI layer must not be able to run commands",
    "os.system": "the AI layer must not be able to run commands",
}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize("module_path", sorted(AI_PACKAGE.glob("*.py")), ids=lambda p: p.name)
def test_ai_modules_cannot_import_execution_machinery(module_path: Path) -> None:
    imported = _imported_modules(module_path)
    for forbidden, why in FORBIDDEN_IMPORTS.items():
        offenders = {m for m in imported if m == forbidden or m.startswith(forbidden + ".")}
        assert not offenders, f"{module_path.name} imports {offenders}: {why}"


def test_assistant_response_carries_no_verdict_field() -> None:
    """A response object with a `severity` or `is_malicious` field would be
    an invitation for a caller to treat model output as a decision. The
    schema simply has nowhere to put one."""
    from detection_engine.ai.assistant import AssistantResponse

    fields = set(AssistantResponse.__dataclass_fields__)
    for forbidden in ("severity", "verdict", "is_malicious", "action", "command"):
        assert forbidden not in fields


def test_llm_protocol_exposes_only_text_generation() -> None:
    """The client contract is `generate(str) -> str`. No tool schema, no
    function calling: there is nothing a model could invoke."""
    from detection_engine.ai.llm import LLMClient

    methods = {m for m in dir(LLMClient) if not m.startswith("_")}
    assert methods == {"generate", "available"}
    # `name` is an annotation, not a callable -- so the protocol's entire
    # surface is: produce text, report reachability, identify yourself.
    assert set(LLMClient.__annotations__) == {"name"}


def test_assistant_never_writes_to_the_knowledge_base(seeded_store, sample_alert) -> None:
    """Asking for an explanation must not change any stored row."""
    from detection_engine.ai.assistant import Assistant
    from detection_engine.ai.llm import TemplateClient
    from detection_engine.ai.retriever import ContextRetriever

    stored = seeded_store.alerts.save(sample_alert)

    def snapshot() -> dict[str, object]:
        return {
            "alerts": [a.model_dump() for a in seeded_store.alerts.list()],
            "playbooks": [p.model_dump() for p in seeded_store.playbooks.list()],
            "articles": [a.model_dump() for a in seeded_store.articles.list()],
            "incidents": [i.model_dump() for i in seeded_store.incidents.list()],
            "actions": [e.model_dump() for e in seeded_store.action_log.list()],
        }

    before = snapshot()
    Assistant(ContextRetriever(seeded_store), TemplateClient()).explain(stored)
    assert snapshot() == before


def test_assistant_output_is_not_executable_by_the_action_registry(
    seeded_store, sample_alert
) -> None:
    """Even if a model emitted a perfect action name, nothing in the
    assistant's return value is wired to the registry -- the only caller of
    `execute_action` is the API's actions router, which requires an
    explicit human confirmation flag."""
    from detection_engine.ai.assistant import Assistant, AssistantResponse
    from detection_engine.ai.llm import TemplateClient
    from detection_engine.ai.retriever import ContextRetriever

    stored = seeded_store.alerts.save(sample_alert)
    response = Assistant(ContextRetriever(seeded_store), TemplateClient()).explain(stored)

    assert isinstance(response, AssistantResponse)
    assert isinstance(response.summary, str)
    # Everything returned is inert data: strings and citation records.
    for document in response.documents:
        assert isinstance(document.excerpt, str)
        assert not callable(document)


def test_only_the_actions_router_calls_execute_action() -> None:
    """Guard against a second, less careful execution path appearing.

    `execute_action` is the one function that can run a command. Any
    module calling it must be the API router that enforces confirmation
    and role, or the registry itself.
    """
    src = Path(__file__).resolve().parents[2] / "src" / "detection_engine"
    allowed = {"registry.py", "actions.py"}
    callers = set()
    for path in src.rglob("*.py"):
        if "execute_action(" in path.read_text():
            callers.add(path.name)
    assert callers <= allowed, f"unexpected caller(s) of execute_action: {callers - allowed}"


def test_prompt_states_the_decision_is_already_made(seeded_store, sample_alert) -> None:
    """Defence in depth: the import boundary is the real guarantee, but the
    prompt should not undercut it by inviting the model to re-judge."""
    from detection_engine.ai.assistant import build_prompt
    from detection_engine.ai.retriever import ContextRetriever

    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    assert "ALREADY decided" in prompt
    assert "Do NOT assess whether the event is truly malicious" in prompt
    assert "Do NOT invent containment steps" in prompt
