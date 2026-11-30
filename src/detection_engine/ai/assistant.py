"""The AI assistant: turn a fired alert into a readable explanation.

Read this module as the enforcement point for the architecture's central
rule. Three things are true of the code below and are worth verifying
rather than trusting:

1. It is called *after* a verdict exists. Its input is a `StoredAlert` --
   an alert that the deterministic engine already produced. There is no
   code path in which this module's output affects whether an alert
   exists, its severity, or its rule.
2. It imports nothing from `detection_engine.actions` and holds no
   reference to anything executable. The model's output is a string that
   is returned to the caller. (tests/unit/test_ai_boundary.py asserts this
   import boundary mechanically, so a future refactor cannot quietly
   break it.)
3. Every generated summary carries the list of documents it was built
   from, so a reader can check each claim against its source.

The prompt reinforces all of this in natural language too, but the
natural-language instruction is the *weakest* of the guarantees here, not
the primary one -- a prompt can be ignored by a model; a missing import
cannot be.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from detection_engine.ai.llm import LLMClient, TemplateClient
from detection_engine.ai.retriever import AlertContext, ContextRetriever, RetrievedDocument
from detection_engine.knowledge.models import StoredAlert
from detection_engine.knowledge.phases import IncidentPhase

SYSTEM_PREAMBLE = """You are a security documentation assistant for an incident-response team.

A deterministic rule engine has ALREADY decided that the event below is suspicious.
That decision is final and is not yours to make, confirm, or question.

Your only job is to help a junior on-call engineer understand the alert quickly.

Rules you must follow:
- Do NOT assess whether the event is truly malicious or a false positive.
- Do NOT invent containment steps. Only describe steps that appear in the
  provided documents.
- Do NOT invent precedent. "Past incidents" means ONLY entries explicitly
  listed under "Similar past incidents" below. MITRE ATT&CK technique IDs
  (T1234-style) are classification labels for THIS alert -- they are not
  past incidents and must never be described as precedent.
- If the documents do not answer something, say so plainly instead of guessing.
- Refer to the documents by their titles so the reader can verify you.
- Be concise: at most 150 words. Plain language, no bullet-point padding.

Write:
(1) one sentence on what the alert means;
(2) the documented first containment step;
(3) relevant precedent -- but ONLY if entries appear under "Similar past
    incidents" below. If it says none are recorded, omit this entirely
    rather than substituting anything else.
"""


@dataclass(frozen=True)
class AssistantResponse:
    """What the assistant produces. Note what is absent: no verdict field,
    no severity, no recommended-action identifier that something could
    execute. The actionable content is `documents`, which the human reads."""

    alert_id: str
    summary: str
    documents: list[RetrievedDocument] = field(default_factory=list)
    model: str = ""
    degraded: bool = False
    """True when the summary came from the template fallback rather than a
    model -- surfaced to the UI so the analyst always knows which they are
    reading."""
    error: str | None = None


class Assistant:
    """Retrieve, prompt, return. No state, no side effects, no writes."""

    def __init__(self, retriever: ContextRetriever, llm: LLMClient) -> None:
        self._retriever = retriever
        self._llm = llm

    @property
    def model_name(self) -> str:
        return self._llm.name

    def explain(self, alert: StoredAlert) -> AssistantResponse:
        context = self._retriever.retrieve(alert)
        prompt = build_prompt(context)

        if isinstance(self._llm, TemplateClient):
            return AssistantResponse(
                alert_id=alert.alert_id,
                summary=_template_summary(context),
                documents=context.documents,
                model=self._llm.name,
                degraded=True,
            )

        try:
            # Strip here rather than trusting each client to: a
            # whitespace-only reply is an empty reply, and that check
            # belongs where the degradation decision is made.
            summary = self._llm.generate(prompt).strip()
        except (httpx.HTTPError, ValueError) as exc:
            # A model failure mid-incident degrades to the deterministic
            # summary rather than surfacing an error page. The analyst is
            # working an active alert; they need the playbook, not a stack
            # trace.
            return AssistantResponse(
                alert_id=alert.alert_id,
                summary=_template_summary(context),
                documents=context.documents,
                model=self._llm.name,
                degraded=True,
                error=f"model unavailable ({type(exc).__name__}), showing documented steps",
            )

        if not summary:
            return AssistantResponse(
                alert_id=alert.alert_id,
                summary=_template_summary(context),
                documents=context.documents,
                model=self._llm.name,
                degraded=True,
                error="model returned an empty response",
            )

        return AssistantResponse(
            alert_id=alert.alert_id,
            summary=summary,
            documents=context.documents,
            model=self._llm.name,
            degraded=False,
        )


def build_prompt(context: AlertContext) -> str:
    """Assemble the full prompt.

    Kept as a module-level function, not a method, so a reviewer (or a
    test) can render exactly what would be sent to a model without
    constructing an assistant or touching a network. "Show me precisely
    what the AI sees" should be a one-line call.
    """
    alert = context.alert
    event = alert.matched_event

    lines = [
        SYSTEM_PREAMBLE,
        "### ALERT (already confirmed by the deterministic rule engine)",
        f"Rule: {alert.rule_title} ({alert.rule_id})",
        f"Severity: {alert.severity.value}",
        f"Description: {alert.description}",
        f"Actor: {event.get('actor', 'unknown')}",
        f"Action: {event.get('action', 'unknown')}",
        f"Resource: {event.get('resource', 'n/a')}",
        f"Source: {event.get('source', 'unknown')}",
        # Spelled out, not just "MITRE:". These IDs sit a few lines above the
        # context block, and an unlabelled list of identifiers next to a
        # request for "precedent" is an invitation to conflate the two --
        # which is exactly what a model did before this was made explicit.
        (
            "MITRE ATT&CK techniques (classification of this alert, not past "
            f"incidents): {', '.join(alert.mitre_techniques) or 'none recorded'}"
        ),
    ]
    if alert.context:
        lines.append(f"Correlation evidence: {alert.context}")

    lines.append("")
    lines.append("### CONTEXT")
    lines.append(_template_summary(context))
    lines.append("")
    lines.append("### YOUR SUMMARY (max 150 words)")
    return "\n".join(lines)


def _template_summary(context: AlertContext) -> str:
    """The model-free summary: retrieved documents, formatted.

    Also embedded in the prompt as the CONTEXT block, so the model and the
    fallback are working from byte-identical source material. If they ever
    disagree, the difference is the model's, not the retrieval's.
    """
    alert = context.alert
    event = alert.matched_event
    parts: list[str] = []

    actor = event.get("actor", "an unknown actor")
    action = event.get("action", "an unknown action")
    parts.append(
        f"Rule '{alert.rule_title}' matched: {actor} performed {action}"
        + (f" on {event['resource']}" if event.get("resource") else "")
        + f". Severity {alert.severity.value}."
    )

    if context.playbook is not None:
        pb = context.playbook
        parts.append(f"\nPlaybook: {pb.title}\n{pb.summary}")
        # Prefer the first containment step -- that is the one an analyst
        # needs within the first minute. Fall back to the first step of any
        # phase for playbooks that are purely investigative.
        containment = [s for s in pb.steps if s.phase is IncidentPhase.CONTAINMENT]
        candidates = containment or pb.steps
        first = min(candidates, key=lambda s: s.order) if candidates else None
        if first is not None:
            suffix = f" (button: {first.action_name})" if first.action_name else ""
            parts.append(f"\nDocumented first step: {first.instruction}{suffix}")
    else:
        parts.append(
            "\nNo playbook is linked to this rule yet. A Knowledge Giver should "
            "write one -- until then, follow the general triage article."
        )

    if context.past_incidents:
        previous = ", ".join(
            f"{i.title} ({i.created_at.date().isoformat()})" for i in context.past_incidents
        )
        parts.append(f"\nSimilar past incidents: {previous}")
    else:
        # Say "none" rather than omitting the section. A prompt that asks for
        # precedent while silently leaving out the data for it invites the
        # model to fill the gap from whatever else is nearby.
        parts.append(
            "\nSimilar past incidents: none recorded for this rule yet."
        )

    if context.contacts:
        who = ", ".join(f"{c.display_name} via {c.channel}" for c in context.contacts[:3])
        parts.append(f"\nNotify: {who}")

    return "\n".join(parts)
