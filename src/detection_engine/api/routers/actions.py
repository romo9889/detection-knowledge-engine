"""Remediation endpoints: the human-in-the-loop boundary.

This is the only router that can change anything outside the database, and
every request through it is attributed to a named human and written to an
append-only log. The AI layer has no path here: `ai/assistant.py` does not
import `actions`, and nothing in the assistant's response is an executable
identifier the frontend forwards automatically -- a person reads the
playbook step and presses the button.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from detection_engine.actions.registry import (
    ACTION_REGISTRY,
    ActionError,
    dry_run_enabled,
    execute_action,
)
from detection_engine.api.deps import AppState, get_state
from detection_engine.api.security import User, current_user
from detection_engine.knowledge.models import ActionLogEntry
from detection_engine.knowledge.repository import ActionLogRepository

router = APIRouter(prefix="/api/actions", tags=["actions"])


class ExecuteRequest(BaseModel):
    parameters: dict[str, str] = {}
    alert_id: str | None = None
    confirmed: bool = False
    """Must be true. An explicit client-side acknowledgement that a human
    chose this: it makes an accidental or replayed request fail closed
    rather than execute."""


class ExecuteResponse(BaseModel):
    action_name: str
    command: list[str]
    dry_run: bool
    succeeded: bool
    output: str
    executed_by: str
    log_id: str


@router.get("")
def list_actions() -> dict[str, Any]:
    return {
        "dry_run": dry_run_enabled(),
        "actions": [
            {
                "name": a.name,
                "title": a.title,
                "description": a.description,
                "phase": a.phase.value,
                "destructive": a.destructive,
                "parameters": [
                    {
                        "name": p.name,
                        "description": p.description,
                        "required": p.required,
                        "example": p.example,
                    }
                    for p in a.parameters
                ],
            }
            for a in ACTION_REGISTRY.values()
        ],
    }


@router.get("/log")
def action_log(
    alert_id: str | None = None, state: AppState = Depends(get_state)
) -> list[dict[str, Any]]:
    return [e.model_dump(mode="json") for e in state.store.action_log.list(alert_id=alert_id)]


@router.post("/{action_name}", response_model=ExecuteResponse)
def run_action(
    action_name: str,
    request: ExecuteRequest,
    state: AppState = Depends(get_state),
    user: User = Depends(current_user),
) -> ExecuteResponse:
    action = ACTION_REGISTRY.get(action_name)
    if action is None:
        raise HTTPException(status_code=404, detail=f"unknown action {action_name!r}")

    if not request.confirmed:
        raise HTTPException(
            status_code=400,
            detail="set confirmed=true; actions require explicit human confirmation",
        )

    # Destructive actions need a senior. Containment that is easy to undo
    # (labelling a pod, cordoning a node) stays available to the on-call
    # engineer who is actually holding the incident -- gating everything
    # behind a senior would just mean waiting while an attacker works.
    if action.destructive and not user.is_giver:
        raise HTTPException(
            status_code=403,
            detail=(
                f"action {action_name!r} is marked destructive and requires the "
                f"knowledge_giver role; you are {user.role.value}"
            ),
        )

    try:
        result = execute_action(action_name, request.parameters)
    except ActionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    entry = state.store.action_log.record(
        ActionLogEntry(
            id=ActionLogRepository.new_id(),
            action_name=action_name,
            alert_id=request.alert_id,
            executed_by=user.name,
            executed_by_role=user.role,
            parameters=request.parameters,
            result=result.output,
            succeeded=result.succeeded,
        )
    )

    return ExecuteResponse(
        action_name=action_name,
        command=result.command,
        dry_run=result.dry_run,
        succeeded=result.succeeded,
        output=result.output,
        executed_by=user.name,
        log_id=entry.id,
    )
