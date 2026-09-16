from datetime import UTC, datetime

from detection_engine.models.common import LogSource, NormalizedEvent
from detection_engine.rules.matcher import CorrelationTracker
from detection_engine.rules.schema import Correlation

T0 = datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC)


def _event(raw: dict) -> NormalizedEvent:
    return NormalizedEvent(
        event_id="e1",
        timestamp=T0,
        source=LogSource.AWS_CLOUDTRAIL,
        actor="arn:aws:iam::123456789012:user/bob",
        source_ip=None,
        action="sts:AssumeRole",
        resource=None,
        raw=raw,
    )


def test_update_returns_none_when_field_path_resolves_to_nothing() -> None:
    """An event that matched the rule's selection but whose `field` path
    (a raw-dict path, e.g. `requestParameters.roleArn`) is entirely absent
    from this particular record -- a malformed or partial record -- must
    be skipped by the tracker rather than crash or silently count it."""
    tracker = CorrelationTracker(
        Correlation(
            type="value_count",
            group_by="actor",
            field="requestParameters.roleArn",
            gte=1,
            window_seconds=60,
        )
    )
    assert tracker.update(_event(raw={})) is None
