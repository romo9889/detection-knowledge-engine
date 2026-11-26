"""Pydantic schemas for the knowledge layer.

Mirrors the structure of the incident-response paper this implements:
playbooks (what to do), contacts (who to tell), articles (what we learned),
incidents (what actually happened). Everything is phase-tagged.

These are *not* StrictBaseModel: unlike alerts and rules, knowledge records
are created and edited by humans through an API, so a `None` field means
"not filled in yet" rather than "bug in our code", and defaults matter more
than frozen immutability.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from detection_engine.knowledge.phases import IncidentPhase
from detection_engine.models.common import Severity


def _now() -> datetime:
    return datetime.now(UTC)


class Role(StrEnum):
    """The two roles from the paper's knowledge-transfer model.

    Deliberately only two. The point of the model is the *direction* of
    knowledge flow (senior -> documented artifact -> junior -> improved
    artifact), and a finer-grained permission system would obscure it.
    """

    KNOWLEDGE_GIVER = "knowledge_giver"
    """Senior engineers. Author detection rules and playbooks, review
    write-ups. The only role permitted to write authoritative content."""

    KNOWLEDGE_WINNER = "knowledge_winner"
    """Junior / on-call engineers. Triage alerts, follow playbooks, record
    what they learned. Can write their own experience, not canon."""


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class KnowledgeBase(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)


class PlaybookStep(KnowledgeBase):
    """One instruction in a playbook.

    `action_name` is the bridge between documentation and execution: if it
    is set, it must name an action in the action registry, and the frontend
    renders a button for it. If it is None the step is manual. The AI layer
    can *show* this field but can never invoke it -- execution goes through
    the API's action endpoint, which requires a human-supplied role header.
    """

    order: int = Field(ge=1)
    phase: IncidentPhase
    instruction: str
    action_name: str | None = None


class Playbook(KnowledgeBase):
    """The documented response for one threat class.

    Linked to a detection rule by `rule_id` so that when that rule fires,
    the system can pull *exactly* this playbook rather than making a human
    search for it. A playbook with `rule_id=None` is general guidance.
    """

    id: str
    rule_id: str | None = None
    title: str
    summary: str
    phase: IncidentPhase = IncidentPhase.CONTAINMENT
    steps: list[PlaybookStep] = Field(default_factory=list)
    contact_roles: list[str] = Field(default_factory=list)
    report_template: str = ""
    """Markdown skeleton for the post-incident write-up, pre-filled by the
    frontend. Standardized templates are the paper's mechanism for making
    write-ups comparable across incidents."""
    tags: list[str] = Field(default_factory=list)
    author: str = ""
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class Contact(KnowledgeBase):
    """One row of the contact matrix: who to notify, in what order."""

    id: str
    role_name: str
    display_name: str
    channel: str
    escalation_order: int = Field(default=1, ge=1)
    threat_tags: list[str] = Field(default_factory=list)
    """Which threat classes route to this contact, matched against an
    alert's `tags`. Empty means "catch-all"."""


class Article(KnowledgeBase):
    """A wiki entry: experience, best practice, or infrastructure note.

    This is the Knowledge Hub's content type and the main thing a
    Knowledge Winner contributes back after handling an incident.
    """

    id: str
    title: str
    body: str
    phase: IncidentPhase | None = None
    tags: list[str] = Field(default_factory=list)
    author: str = ""
    author_role: Role = Role.KNOWLEDGE_WINNER
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class Incident(KnowledgeBase):
    """A triaged alert with human work attached.

    Separate from the alert itself: an alert is machine output and is never
    edited, an incident is the human record built on top of it. Keeping
    them apart means the audit trail of "what the engine said" stays
    pristine even as the human narrative is revised.
    """

    id: str
    alert_id: str
    rule_id: str
    title: str
    phase: IncidentPhase
    status: AlertStatus = AlertStatus.TRIAGED
    assigned_to: str = ""
    notes: str = ""
    report: str = ""
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class StoredAlert(KnowledgeBase):
    """An Alert as persisted by the database sink, plus triage state.

    The `Alert` model itself is frozen and source-of-truth; this wraps it
    with the mutable fields the triage workflow needs (phase, status) so
    that updating triage state never mutates engine output.
    """

    alert_id: str
    rule_id: str
    rule_title: str
    severity: Severity
    description: str
    mitre_techniques: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    matched_event: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_now)
    phase: IncidentPhase = IncidentPhase.DETECTION
    status: AlertStatus = AlertStatus.NEW


class ActionLogEntry(KnowledgeBase):
    """Audit record of a remediation action a *human* executed.

    Every field answering "who, what, when, on which alert" is mandatory in
    practice: this log is the evidence that the human-in-the-loop boundary
    was actually respected, so it records the operator identity, never the
    AI.
    """

    id: str
    action_name: str
    alert_id: str | None
    executed_by: str
    executed_by_role: Role
    parameters: dict[str, Any] = Field(default_factory=dict)
    result: str = ""
    succeeded: bool = True
    executed_at: datetime = Field(default_factory=_now)
