"""Alert endpoints: the triage dashboard's data source."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from detection_engine.api.deps import AppState, get_state
from detection_engine.api.security import User, current_user
from detection_engine.knowledge.models import AlertStatus, Incident, StoredAlert
from detection_engine.knowledge.phases import PHASES, IncidentPhase
from detection_engine.knowledge.repository import IncidentRepository

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class TriageUpdate(BaseModel):
    status: AlertStatus | None = None
    phase: IncidentPhase | None = None


class IncidentUpdate(BaseModel):
    title: str | None = None
    notes: str | None = None
    report: str | None = None
    phase: IncidentPhase | None = None
    status: AlertStatus | None = None


class AlertStats(BaseModel):
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    by_phase: dict[str, int]


@router.get("", response_model=list[StoredAlert])
def list_alerts(
    state: AppState = Depends(get_state),
    limit: int = Query(default=100, le=500),
    offset: int = Query(default=0, ge=0),
    status: AlertStatus | None = None,
    severity: str | None = None,
    rule_id: str | None = None,
) -> list[StoredAlert]:
    return state.store.alerts.list(
        limit=limit, offset=offset, status=status, severity=severity, rule_id=rule_id
    )


@router.get("/stats", response_model=AlertStats)
def alert_stats(state: AppState = Depends(get_state)) -> AlertStats:
    by_status = state.store.alerts.count_by_status()
    return AlertStats(
        total=sum(by_status.values()),
        by_status=by_status,
        by_severity=state.store.alerts.count_by_severity(),
        by_phase=state.store.alerts.count_by_phase(),
    )


@router.get("/{alert_id}", response_model=StoredAlert)
def get_alert(alert_id: str, state: AppState = Depends(get_state)) -> StoredAlert:
    alert = state.store.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")
    return alert


@router.patch("/{alert_id}/triage", response_model=StoredAlert)
def triage_alert(
    alert_id: str,
    update: TriageUpdate,
    state: AppState = Depends(get_state),
    user: User = Depends(current_user),
) -> StoredAlert:
    """Move an alert's status/phase.

    Open to Knowledge Winners by design -- triage is precisely their job.
    Note that only triage state changes; the alert's rule, severity and
    matched event are not writable through any endpoint, so the record of
    what the engine decided cannot be edited after the fact.
    """
    updated = state.store.alerts.update_triage(alert_id, status=update.status, phase=update.phase)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")
    return updated


@router.get("/{alert_id}/incident", response_model=Incident | None)
def get_incident(alert_id: str, state: AppState = Depends(get_state)) -> Incident | None:
    return state.store.incidents.for_alert(alert_id)


@router.put("/{alert_id}/incident", response_model=Incident)
def upsert_incident(
    alert_id: str,
    update: IncidentUpdate,
    state: AppState = Depends(get_state),
    user: User = Depends(current_user),
) -> Incident:
    """Create or update the human write-up attached to an alert.

    Kept separate from the alert itself so the machine record stays
    immutable while the human narrative is revised. Saving a report here
    also indexes it for retrieval, which is the learning loop: this
    write-up becomes context the assistant retrieves for the next
    occurrence of the same rule.
    """
    alert = state.store.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")

    existing = state.store.incidents.for_alert(alert_id)
    incident = Incident(
        id=existing.id if existing else IncidentRepository.new_id(),
        alert_id=alert_id,
        rule_id=alert.rule_id,
        title=update.title or (existing.title if existing else alert.rule_title),
        phase=update.phase or (existing.phase if existing else alert.phase),
        status=update.status or (existing.status if existing else AlertStatus.TRIAGED),
        assigned_to=existing.assigned_to if existing else user.name,
        notes=update.notes if update.notes is not None else (existing.notes if existing else ""),
        report=update.report if update.report is not None else (existing.report if existing else ""),
        created_at=existing.created_at if existing else alert.created_at,
    )
    saved = state.store.incidents.upsert(incident)
    state.store.alerts.update_triage(alert_id, status=saved.status, phase=saved.phase)
    return saved


@router.get("/{alert_id}/context")
def alert_context(alert_id: str, state: AppState = Depends(get_state)) -> dict[str, Any]:
    """Everything the knowledge layer knows about this alert -- playbook,
    contacts, history -- with no model involved.

    Deliberately separate from the assistant endpoint: this is the
    *deterministic* knowledge lookup. An analyst who distrusts the AI
    entirely can work from this endpoint alone and lose nothing except
    the prose.
    """
    alert = state.store.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")

    playbook = state.store.playbooks.for_rule(alert.rule_id)
    return {
        "alert": alert.model_dump(mode="json"),
        "playbook": playbook.model_dump(mode="json") if playbook else None,
        "contacts": [c.model_dump(mode="json") for c in state.store.contacts.for_tags(alert.tags)],
        "past_incidents": [
            i.model_dump(mode="json")
            for i in state.store.incidents.for_rule(alert.rule_id, exclude_alert=alert_id)
        ],
        "phases": [p.model_dump(mode="json") for p in PHASES],
    }
