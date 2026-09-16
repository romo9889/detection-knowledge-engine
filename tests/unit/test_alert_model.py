from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from detection_engine.models.alert import Alert
from detection_engine.models.common import LogSource, NormalizedEvent, Severity


def _event() -> NormalizedEvent:
    return NormalizedEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC),
        source=LogSource.AWS_CLOUDTRAIL,
        actor="arn:aws:iam::123456789012:user/bob",
        source_ip="203.0.113.5",
        action="sts:AssumeRole",
        resource="arn:aws:iam::123456789012:role/Admin",
        raw={"eventName": "AssumeRole"},
    )


def test_alert_autogenerates_id_and_timestamp() -> None:
    alert = Alert(
        rule_id="r1",
        rule_title="Test Rule",
        severity=Severity.HIGH,
        description="desc",
        matched_event=_event(),
    )
    assert alert.alert_id
    assert alert.created_at.tzinfo is not None


def test_alert_rejects_unknown_field() -> None:
    """Alert is our own output schema (StrictBaseModel, extra='forbid') --
    an unrecognized field is a bug in the caller, and must fail loudly."""
    with pytest.raises(ValidationError):
        Alert.model_validate(
            {
                "rule_id": "r1",
                "rule_title": "Test",
                "severity": "high",
                "description": "desc",
                "matched_event": _event().model_dump(mode="json"),
                "not_a_real_field": True,
            }
        )


def test_normalized_event_is_frozen() -> None:
    """StrictBaseModel is frozen: rules must not be able to mutate the
    event they're matching against mid-evaluation."""
    event = _event()
    with pytest.raises(ValidationError):
        event.actor = "someone-else"  # type: ignore[misc]
