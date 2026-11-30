"""Retrieval and summarisation behaviour (the parts that aren't the
safety boundary -- those live in test_ai_boundary.py)."""

from __future__ import annotations

import httpx

from detection_engine.ai.assistant import Assistant, build_prompt
from detection_engine.ai.llm import TemplateClient
from detection_engine.ai.retriever import ContextRetriever
from detection_engine.knowledge.models import AlertStatus, Incident
from detection_engine.knowledge.phases import IncidentPhase


class StubLLM:
    """A model that records what it was asked and returns a fixed answer."""

    name = "stub"

    def __init__(self, reply: str = "A privileged pod was created.") -> None:
        self.reply = reply
        self.prompts: list[str] = []

    def available(self) -> bool:
        return True

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.reply


class FailingLLM(StubLLM):
    name = "failing"

    def generate(self, prompt: str) -> str:
        raise httpx.ConnectError("connection refused")


def test_retrieval_finds_the_playbook_for_the_rule(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store).retrieve(stored)

    assert context.has_playbook
    assert context.playbook.id == "pb_k8s_privileged_pod"
    assert context.contacts


def test_retrieval_never_returns_a_competing_playbook(seeded_store, sample_alert) -> None:
    """Playbooks share vocabulary, so keyword search will happily surface
    another rule's. Showing an analyst two sets of containment steps is a
    correctness problem, not a ranking nicety."""
    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store).retrieve(stored)

    playbooks = [d for d in context.documents if d.doc_type == "playbook"]
    assert len(playbooks) == 1
    assert playbooks[0].doc_id == "pb_k8s_privileged_pod"


def test_retrieval_falls_back_to_search_when_no_playbook_is_linked(
    knowledge_store, sample_alert
) -> None:
    from detection_engine.knowledge.models import Article

    knowledge_store.articles.upsert(
        Article(id="a1", title="Privileged pods", body="Kubernetes privileged pod guidance.")
    )
    stored = knowledge_store.alerts.save(sample_alert)
    context = ContextRetriever(knowledge_store).retrieve(stored)

    assert not context.has_playbook
    assert any(d.doc_type == "article" for d in context.documents)


def test_retrieval_includes_past_incidents_as_precedent(seeded_store, sample_alert) -> None:
    seeded_store.incidents.upsert(
        Incident(id="inc_old", alert_id="older", rule_id="k8s_privileged_pod_creation",
                 title="Same thing last month", phase=IncidentPhase.POST_INCIDENT,
                 status=AlertStatus.RESOLVED, notes="Was a Helm misconfiguration.")
    )
    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store).retrieve(stored)

    assert [i.id for i in context.past_incidents] == ["inc_old"]
    assert any(d.doc_id == "inc_old" for d in context.documents)


def test_excerpts_are_capped(seeded_store, sample_alert) -> None:
    """An unbounded prompt is both a cost and a quality problem."""
    from detection_engine.ai.retriever import MAX_EXCERPT_CHARS

    huge = seeded_store.playbooks.get("pb_k8s_privileged_pod")
    seeded_store.playbooks.upsert(huge.model_copy(update={"summary": "x " * 5000}))

    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store).retrieve(stored)
    for document in context.documents:
        assert len(document.excerpt) <= MAX_EXCERPT_CHARS + 2


def test_document_count_is_bounded(seeded_store, sample_alert) -> None:
    from detection_engine.knowledge.models import Article

    for i in range(30):
        seeded_store.articles.upsert(
            Article(id=f"a{i}", title=f"Privileged pod note {i}",
                    body="kubernetes privileged pod escalation container")
        )
    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store, max_documents=5).retrieve(stored)
    assert len(context.documents) <= 5


def test_assistant_uses_the_model_when_one_is_available(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    llm = StubLLM()
    response = Assistant(ContextRetriever(seeded_store), llm).explain(stored)

    assert response.summary == "A privileged pod was created."
    assert response.degraded is False
    assert response.model == "stub"
    assert response.documents


def test_the_prompt_contains_the_retrieved_playbook(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    llm = StubLLM()
    Assistant(ContextRetriever(seeded_store), llm).explain(stored)

    prompt = llm.prompts[0]
    assert "Privileged Pod / Container Escape Attempt" in prompt
    assert "deny-all NetworkPolicy" in prompt
    assert "compromised-sa" in prompt


def test_a_model_failure_degrades_to_the_documented_steps(seeded_store, sample_alert) -> None:
    """An outage mid-incident must still leave the analyst with the
    playbook, not an error page."""
    stored = seeded_store.alerts.save(sample_alert)
    response = Assistant(ContextRetriever(seeded_store), FailingLLM()).explain(stored)

    assert response.degraded is True
    assert response.error is not None and "model unavailable" in response.error
    assert "deny-all NetworkPolicy" in response.summary
    assert response.documents


def test_an_empty_model_response_degrades_too(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    response = Assistant(ContextRetriever(seeded_store), StubLLM(reply="   ")).explain(stored)

    assert response.degraded is True
    assert response.error == "model returned an empty response"
    assert response.summary.strip()


def test_template_summary_contains_the_first_containment_step(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    response = Assistant(ContextRetriever(seeded_store), TemplateClient()).explain(stored)

    assert response.degraded is True
    assert "Documented first step" in response.summary
    assert "isolate_pod" in response.summary
    assert "Notify:" in response.summary


def test_template_summary_says_so_when_no_playbook_exists(knowledge_store, sample_alert) -> None:
    stored = knowledge_store.alerts.save(sample_alert)
    response = Assistant(ContextRetriever(knowledge_store), TemplateClient()).explain(stored)
    assert "No playbook is linked" in response.summary


def test_the_model_and_the_fallback_see_identical_source_material(
    seeded_store, sample_alert
) -> None:
    """If the two ever disagree, the difference is the model's, not the
    retrieval's -- which is what makes a bad summary diagnosable."""
    from detection_engine.ai.assistant import _template_summary

    stored = seeded_store.alerts.save(sample_alert)
    context = ContextRetriever(seeded_store).retrieve(stored)
    assert _template_summary(context) in build_prompt(context)


def test_client_from_env_honours_the_disable_switch(monkeypatch) -> None:
    from detection_engine.ai.llm import client_from_env

    monkeypatch.setenv("AI_ENABLED", "false")
    assert isinstance(client_from_env(), TemplateClient)


def test_client_from_env_falls_back_when_ollama_is_unreachable(monkeypatch) -> None:
    """A missing model must never be the reason an alert can't be triaged."""
    from detection_engine.ai import llm as llm_module

    monkeypatch.setenv("AI_ENABLED", "true")
    monkeypatch.setattr(llm_module.OllamaClient, "available", lambda self: False)
    assert isinstance(llm_module.client_from_env(), TemplateClient)


def test_ollama_availability_check_survives_a_network_error(monkeypatch) -> None:
    from detection_engine.ai.llm import OllamaClient

    def boom(*args, **kwargs):
        raise httpx.ConnectError("no route to host")

    monkeypatch.setattr(httpx, "get", boom)
    assert OllamaClient().available() is False


# ---------------------------------------------------------------------------
# Regression: the model invented precedent that did not exist.
#
# Observed output: "There is a precedent from past incidents (T1610 and
# T1611)..." -- those are the alert's MITRE technique IDs, not incidents.
#
# Root cause was prompt design, not sampling: the preamble asked for a
# precedent section unconditionally, while the context block said nothing
# at all when there was no history. Asked to write a section with no data
# for it, the model filled the gap from the nearest identifier-shaped text.
# ---------------------------------------------------------------------------


def test_prompt_states_explicitly_when_there_is_no_history(seeded_store, sample_alert) -> None:
    """Absence must be stated, not implied by omission."""
    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    assert "Similar past incidents: none recorded for this rule yet." in prompt


def test_prompt_labels_mitre_ids_so_they_cannot_read_as_incidents(
    seeded_store, sample_alert
) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    assert "MITRE ATT&CK techniques (classification of this alert, not past incidents)" in prompt
    # The bare, ambiguous label is what made the two conflatable.
    assert "\nMITRE: " not in prompt


def test_prompt_forbids_inventing_precedent(seeded_store, sample_alert) -> None:
    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    assert "Do NOT invent precedent" in prompt
    assert "they are not" in prompt and "past incidents" in prompt
    # The precedent section must be conditional, not unconditional.
    assert "ONLY if entries appear" in prompt


def test_prompt_lists_real_history_when_it_exists(seeded_store, sample_alert) -> None:
    """The conditional must not suppress genuine precedent."""
    seeded_store.incidents.upsert(
        Incident(
            id="inc_real",
            alert_id="older-alert",
            rule_id="k8s_privileged_pod_creation",
            title="Helm chart shipped privileged: true",
            phase=IncidentPhase.POST_INCIDENT,
            status=AlertStatus.RESOLVED,
            notes="Chart default, not an attacker.",
        )
    )
    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    assert "Helm chart shipped privileged" in prompt
    assert "none recorded for this rule yet" not in prompt


def test_mitre_ids_never_appear_inside_the_history_line(seeded_store, sample_alert) -> None:
    """The specific confusion, pinned: whatever follows 'Similar past
    incidents:' must never be the alert's technique IDs."""
    stored = seeded_store.alerts.save(sample_alert)
    prompt = build_prompt(ContextRetriever(seeded_store).retrieve(stored))

    history_line = next(
        line for line in prompt.splitlines() if line.startswith("Similar past incidents:")
    )
    for technique in stored.mitre_techniques:
        assert technique not in history_line
