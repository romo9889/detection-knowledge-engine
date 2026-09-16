from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from detection_engine.models.common import LogSource
from detection_engine.models.k8s_audit import K8sAuditEvent
from tests.conftest import k8s_pod_record

T0 = datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC)


def test_privileged_pod_record_parses_and_survives_in_raw() -> None:
    record = k8s_pod_record(
        T0, request_object={"spec": {"containers": [{"securityContext": {"privileged": True}}]}}
    )
    event = K8sAuditEvent.model_validate(record)
    assert event.request_object["spec"]["containers"][0]["securityContext"]["privileged"] is True


def test_unknown_top_level_field_does_not_break_parsing() -> None:
    record = k8s_pod_record(T0)
    record["impersonatedUser"] = {"username": "system:admin"}
    event = K8sAuditEvent.model_validate(record)
    assert "impersonatedUser" in (event.model_extra or {})


@pytest.mark.parametrize("missing_field", ["auditID", "verb", "user", "stageTimestamp"])
def test_missing_required_field_raises(missing_field: str) -> None:
    record = k8s_pod_record(T0)
    del record[missing_field]
    with pytest.raises(ValidationError):
        K8sAuditEvent.model_validate(record)


def test_to_normalized_builds_namespace_scoped_resource_path() -> None:
    record = k8s_pod_record(T0, username="mallory")
    normalized = K8sAuditEvent.model_validate(record).to_normalized()
    assert normalized.source == LogSource.K8S_AUDIT
    assert normalized.action == "k8s:pods:create"
    assert normalized.resource == "default/pods/x"
    assert normalized.actor == "mallory"


def test_to_normalized_handles_missing_object_ref() -> None:
    """Some K8s audit events (e.g. non-resource requests like /healthz) have
    no objectRef at all -- normalization must degrade gracefully, not raise."""
    record = k8s_pod_record(T0)
    del record["objectRef"]
    normalized = K8sAuditEvent.model_validate(record).to_normalized()
    assert normalized.resource is None
    assert normalized.action == "k8s:create"
