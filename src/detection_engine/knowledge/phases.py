"""The incident-response lifecycle, as fixed reference data.

These six phases are the backbone of the knowledge layer: every playbook
belongs to exactly one phase, and every alert is mapped onto one. They are
hard-coded rather than user-editable on purpose -- the phase model is the
*taxonomy* the rest of the knowledge base is organized by, so letting it
drift per-deployment would make playbooks from two installs incomparable.

German names are carried alongside the English ones because the source
model (the FOM incident-response paper this layer implements) names them in
German; keeping both means a report can be rendered in either language
without a translation table living somewhere else.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from detection_engine.models.common import StrictBaseModel


class IncidentPhase(StrEnum):
    """Ordered: a real incident walks these roughly in sequence."""

    PREPARATION = "preparation"
    DETECTION = "detection"
    CONTAINMENT = "containment"
    ERADICATION = "eradication"
    RECOVERY = "recovery"
    POST_INCIDENT = "post_incident"


class PhaseInfo(StrictBaseModel):
    id: IncidentPhase
    order_index: int = Field(ge=1)
    name_en: str
    name_de: str
    description: str


PHASES: tuple[PhaseInfo, ...] = (
    PhaseInfo(
        id=IncidentPhase.PREPARATION,
        order_index=1,
        name_en="Preparation",
        name_de="Vorbereitung",
        description=(
            "Everything done before an incident: writing detection rules and "
            "playbooks, maintaining the contact matrix, documenting the "
            "infrastructure. The detection rules in rules/ are themselves a "
            "Preparation-phase artifact."
        ),
    ),
    PhaseInfo(
        id=IncidentPhase.DETECTION,
        order_index=2,
        name_en="Detection",
        name_de="Erkennung",
        description=(
            "Identifying that something happened. This is where the "
            "deterministic rule engine operates: a rule match produces an "
            "alert, which enters the knowledge layer at this phase."
        ),
    ),
    PhaseInfo(
        id=IncidentPhase.CONTAINMENT,
        order_index=3,
        name_en="Containment",
        name_de="Eindämmung",
        description=(
            "Limiting the blast radius without yet removing the cause: "
            "isolating a pod, revoking a session, closing a security group. "
            "Every action in the action registry is a containment step."
        ),
    ),
    PhaseInfo(
        id=IncidentPhase.ERADICATION,
        order_index=4,
        name_en="Eradication",
        name_de="Beseitigung",
        description=(
            "Removing the root cause: deleting the malicious workload, "
            "rotating the compromised credential, patching the path in."
        ),
    ),
    PhaseInfo(
        id=IncidentPhase.RECOVERY,
        order_index=5,
        name_en="Recovery",
        name_de="Wiederherstellung",
        description=(
            "Returning to normal operation and verifying the attacker is "
            "actually gone: restoring workloads, re-enabling telemetry, "
            "monitoring for recurrence."
        ),
    ),
    PhaseInfo(
        id=IncidentPhase.POST_INCIDENT,
        order_index=6,
        name_en="Post-Incident Activity",
        name_de="Nachbereitung",
        description=(
            "The learning loop that justifies the whole knowledge layer: the "
            "write-up, the tuning change to the rule that fired, the new "
            "playbook. Feeds straight back into Preparation."
        ),
    ),
)

PHASES_BY_ID: dict[IncidentPhase, PhaseInfo] = {phase.id: phase for phase in PHASES}


def default_phase_for_alert() -> IncidentPhase:
    """A fresh alert always lands in Detection.

    It only moves on when a *human* moves it -- the engine detects, it does
    not contain. Advancing the phase is a deliberate triage act, recorded
    with who did it.
    """
    return IncidentPhase.DETECTION
