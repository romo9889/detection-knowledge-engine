"""AI assistant endpoint.

One endpoint, one verb, one kind of output: text plus citations. There is
deliberately no endpoint here that creates a rule, changes an alert, or
triggers an action -- not because those are filtered, but because this
router imports nothing capable of them.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from detection_engine.ai.assistant import build_prompt
from detection_engine.api.deps import AppState, get_state

router = APIRouter(prefix="/api/assistant", tags=["assistant"])


class DocumentCitation(BaseModel):
    doc_type: str
    doc_id: str
    title: str
    excerpt: str


class ExplainResponse(BaseModel):
    alert_id: str
    summary: str
    documents: list[DocumentCitation]
    model: str
    degraded: bool
    error: str | None = None
    disclaimer: str = (
        "Generated from the retrieved documents listed below. The detection "
        "decision was made by the deterministic rule engine, not by this model. "
        "This assistant cannot execute any action."
    )


@router.get("/status")
def assistant_status(state: AppState = Depends(get_state)) -> dict[str, object]:
    return {
        "model": state.llm.name,
        "available": state.llm.available(),
        "capabilities": ["summarize_alert", "retrieve_playbook", "cite_past_incidents"],
        # Enumerated explicitly so the UI can display the boundary to the
        # analyst rather than asking them to take it on trust.
        "restrictions": [
            "cannot decide whether an event is malicious",
            "cannot create, edit or delete detection rules",
            "cannot execute remediation actions",
            "cannot write to the knowledge base",
        ],
    }


@router.post("/explain/{alert_id}", response_model=ExplainResponse)
def explain_alert(alert_id: str, state: AppState = Depends(get_state)) -> ExplainResponse:
    alert = state.store.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")

    response = state.assistant.explain(alert)
    return ExplainResponse(
        alert_id=response.alert_id,
        summary=response.summary,
        documents=[DocumentCitation(**d.__dict__) for d in response.documents],
        model=response.model,
        degraded=response.degraded,
        error=response.error,
    )


@router.get("/prompt/{alert_id}")
def inspect_prompt(alert_id: str, state: AppState = Depends(get_state)) -> dict[str, str]:
    """Return the exact prompt that would be sent to the model.

    An auditability endpoint, not a debug leftover. "What is the AI
    allowed to see?" should be answerable by anyone reviewing this
    system, without reading Python.
    """
    alert = state.store.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id!r}")
    from detection_engine.ai.retriever import ContextRetriever

    context = ContextRetriever(state.store).retrieve(alert)
    return {"alert_id": alert_id, "prompt": build_prompt(context)}
