"""Retrieval half of the RAG pipeline: assemble the context an alert needs.

This module is the *only* thing that decides what the language model is
allowed to see. It takes a KnowledgeStore and returns a plain data object;
it never calls a model, and nothing downstream of it can reach back into
the database. That separation is the reason the AI layer is auditable --
to answer "what could the model have known?", you read one dataclass.

Retrieval is deliberately two-tier:

1. **Exact join** on `rule_id` for the playbook. The alert knows which rule
   fired and a playbook declares which rule it covers, so the primary
   lookup involves no ranking, no similarity, and no chance of retrieving
   the wrong playbook. This is the part that must not be fuzzy.
2. **Full-text search** for supporting material (past incidents, wiki
   articles). Here best-effort ranking is fine: if it surfaces a
   marginally relevant article, the cost is a slightly worse summary, not
   a wrong containment step.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from detection_engine.knowledge.models import Contact, Incident, Playbook, StoredAlert
from detection_engine.knowledge.repository import KnowledgeStore


@dataclass(frozen=True)
class RetrievedDocument:
    """One citable piece of evidence handed to the model.

    `doc_type` and `doc_id` travel all the way through to the API response
    so the frontend can link each claim back to the document behind it. An
    AI answer without these is not checkable, and an uncheckable answer is
    exactly what this architecture is designed to avoid.
    """

    doc_type: str
    doc_id: str
    title: str
    excerpt: str


@dataclass(frozen=True)
class AlertContext:
    """Everything retrieved for one alert. Read-only by construction."""

    alert: StoredAlert
    playbook: Playbook | None
    past_incidents: list[Incident] = field(default_factory=list)
    contacts: list[Contact] = field(default_factory=list)
    documents: list[RetrievedDocument] = field(default_factory=list)

    @property
    def has_playbook(self) -> bool:
        return self.playbook is not None


MAX_EXCERPT_CHARS = 1200
"""Cap per document. Keeps the prompt bounded regardless of how long a
Knowledge Giver's playbook grows -- an unbounded prompt is both a cost
problem and a quality problem (the model starts ignoring the middle)."""


def _excerpt(text: str, limit: int = MAX_EXCERPT_CHARS) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0] + " …"


class ContextRetriever:
    """Builds an AlertContext. Holds a KnowledgeStore; exposes only reads."""

    def __init__(self, store: KnowledgeStore, max_documents: int = 5) -> None:
        self._store = store
        self._max_documents = max_documents

    def retrieve(self, alert: StoredAlert) -> AlertContext:
        playbook = self._store.playbooks.for_rule(alert.rule_id)

        past_incidents = self._store.incidents.for_rule(
            alert.rule_id, limit=3, exclude_alert=alert.alert_id
        )
        contacts = self._store.contacts.for_tags(alert.tags)

        documents: list[RetrievedDocument] = []
        if playbook is not None:
            documents.append(
                RetrievedDocument(
                    doc_type="playbook",
                    doc_id=playbook.id,
                    title=playbook.title,
                    excerpt=_excerpt(_render_playbook(playbook)),
                )
            )
        for incident in past_incidents:
            documents.append(
                RetrievedDocument(
                    doc_type="incident",
                    doc_id=incident.id,
                    title=f"Past incident: {incident.title}",
                    excerpt=_excerpt(f"{incident.notes}\n{incident.report}".strip()),
                )
            )

        # Top up with full-text hits, skipping anything the exact lookups
        # already supplied so the model never sees the same text twice.
        seen = {(d.doc_type, d.doc_id) for d in documents}
        query = f"{alert.rule_title} {alert.description} {' '.join(alert.tags)}"
        for hit in self._store.search(query, limit=self._max_documents * 2):
            key = (hit["doc_type"], hit["doc_id"])
            if key in seen or len(documents) >= self._max_documents:
                continue
            # Never let keyword search add a *second* playbook once the
            # exact rule_id join already found the authoritative one.
            # Playbooks share vocabulary heavily ("privilege escalation"
            # appears in most of them), so FTS will happily surface a
            # different rule's playbook -- and an analyst shown two sets of
            # containment steps may follow the wrong one. Supporting
            # material (articles, past incidents) carries no such risk.
            if hit["doc_type"] == "playbook" and playbook is not None:
                continue
            seen.add(key)
            documents.append(
                RetrievedDocument(
                    doc_type=hit["doc_type"],
                    doc_id=hit["doc_id"],
                    title=hit["title"],
                    excerpt=_excerpt(hit["body"]),
                )
            )

        return AlertContext(
            alert=alert,
            playbook=playbook,
            past_incidents=past_incidents,
            contacts=contacts,
            documents=documents,
        )


def _render_playbook(playbook: Playbook) -> str:
    lines = [playbook.summary, ""]
    for step in sorted(playbook.steps, key=lambda s: s.order):
        marker = f" (button: {step.action_name})" if step.action_name else ""
        lines.append(f"{step.order}. [{step.phase.value}] {step.instruction}{marker}")
    return "\n".join(lines)
