"""Detection-rule endpoints: read, validate, upload, reload, scan.

Uploading a rule is a Knowledge Giver operation. Note what the upload path
does *not* do: it never writes a rule file that failed validation. The
YAML is parsed and validated against the full `DetectionRule` schema --
including the condition grammar and its selection references -- before it
is allowed to touch the rules directory. A rule that would crash the
engine is rejected at the boundary, not discovered at match time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ValidationError

from detection_engine.api.deps import AppState, get_state
from detection_engine.api.security import User, require_giver
from detection_engine.ingestion.readers import iter_ndjson
from detection_engine.models.common import LogSource

router = APIRouter(prefix="/api/rules", tags=["rules"])


class RuleSummary(BaseModel):
    id: str
    title: str
    level: str
    source: str
    description: str
    mitre: list[str]
    tags: list[str]
    has_correlation: bool
    falsepositives: list[str]


class RuleUpload(BaseModel):
    filename: str
    content: str
    """Raw YAML. Sent as text, not as a parsed object, so the stored file
    is byte-identical to what the author reviewed."""


class ValidationResponse(BaseModel):
    valid: bool
    rule_id: str | None = None
    errors: list[str] = []


class ScanRequest(BaseModel):
    source: LogSource | None = None
    limit: int = 10000


class ScanResponse(BaseModel):
    events_scanned: int
    alerts_created: int
    alert_ids: list[str]
    errors: list[str] = []


def _summarize(rule: Any) -> RuleSummary:
    return RuleSummary(
        id=rule.id,
        title=rule.title,
        level=rule.level.value,
        source=rule.logsource.source.value,
        description=rule.description,
        mitre=list(rule.mitre_techniques),
        tags=list(rule.tags),
        has_correlation=rule.correlation is not None,
        falsepositives=list(rule.falsepositives),
    )


@router.get("")
def list_rules(state: AppState = Depends(get_state)) -> dict[str, Any]:
    return {
        "rules": [_summarize(r).model_dump() for r in state.ruleset.rules],
        # Surfaced, not swallowed: a rule that failed to load is a hole in
        # coverage and belongs on screen.
        "load_errors": [
            {"path": str(e.path), "message": e.message} for e in state.ruleset.errors
        ],
    }


@router.get("/{rule_id}")
def get_rule(rule_id: str, state: AppState = Depends(get_state)) -> dict[str, Any]:
    for rule in state.ruleset.rules:
        if rule.id == rule_id:
            playbook = state.store.playbooks.for_rule(rule_id)
            return {
                "rule": rule.model_dump(mode="json", by_alias=True),
                "playbook_id": playbook.id if playbook else None,
            }
    raise HTTPException(status_code=404, detail=f"no rule {rule_id!r}")


@router.post("/validate", response_model=ValidationResponse)
def validate_rule(upload: RuleUpload) -> ValidationResponse:
    """Dry-run validation. Open to any role: checking a rule is harmless
    and letting a Winner validate a draft before asking a Giver to merge
    it is exactly the knowledge-transfer loop working."""
    return _validate_yaml(upload.content)


def _validate_yaml(content: str) -> ValidationResponse:
    from detection_engine.rules.schema import DetectionRule

    try:
        raw = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return ValidationResponse(valid=False, errors=[f"invalid YAML: {exc}"])
    if not isinstance(raw, dict):
        return ValidationResponse(valid=False, errors=["rule must be a YAML mapping"])
    try:
        rule = DetectionRule.model_validate(raw)
    except ValidationError as exc:
        return ValidationResponse(
            valid=False,
            errors=[f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()],
        )
    return ValidationResponse(valid=True, rule_id=rule.id)


@router.post("", response_model=ValidationResponse)
def upload_rule(
    upload: RuleUpload,
    state: AppState = Depends(get_state),
    user: User = Depends(require_giver),
) -> ValidationResponse:
    result = _validate_yaml(upload.content)
    if not result.valid:
        raise HTTPException(status_code=422, detail={"errors": result.errors})

    filename = Path(upload.filename).name  # strip any directory component
    if not filename.endswith((".yml", ".yaml")):
        raise HTTPException(status_code=400, detail="filename must end in .yml or .yaml")

    target = state.rules_dir / filename
    # Confine writes to the rules directory. `.name` above already removes
    # traversal, but resolving and re-checking means a future change to
    # the filename handling cannot silently reintroduce an escape.
    if not target.resolve().is_relative_to(state.rules_dir.resolve()):
        raise HTTPException(status_code=400, detail="filename escapes the rules directory")

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(upload.content, encoding="utf-8")
    state.reload_rules()
    return result


@router.post("/reload")
def reload_rules(
    state: AppState = Depends(get_state), user: User = Depends(require_giver)
) -> dict[str, Any]:
    ruleset = state.reload_rules()
    return {
        "loaded": len(ruleset.rules),
        "errors": [{"path": str(e.path), "message": e.message} for e in ruleset.errors],
    }


@router.post("/scan", response_model=ScanResponse)
def scan_logs(request: ScanRequest, state: AppState = Depends(get_state)) -> ScanResponse:
    """Replay log files through the engine and persist whatever matches.

    Batch counterpart to the streaming pipeline: same `RuleEngine`, same
    rules, same verdicts -- only the event source differs. Having both
    share one engine is what makes "scan" a reproduction of production
    behaviour rather than a second, subtly different implementation.
    """
    files = {
        LogSource.AWS_CLOUDTRAIL: state.data_dir / "cloudtrail.ndjson",
        LogSource.K8S_AUDIT: state.data_dir / "k8s_audit.ndjson",
    }
    if request.source is not None:
        files = {request.source: files[request.source]}

    scanned = 0
    alert_ids: list[str] = []
    errors: list[str] = []

    for source, path in files.items():
        if not path.exists():
            errors.append(f"{path} does not exist")
            continue
        for event in iter_ndjson(path, source):
            if scanned >= request.limit:
                break
            scanned += 1
            for alert in state.ruleset.engine.evaluate(event):
                state.store.alerts.save(alert)
                alert_ids.append(alert.alert_id)

    return ScanResponse(
        events_scanned=scanned,
        alerts_created=len(alert_ids),
        alert_ids=alert_ids,
        errors=errors,
    )
