import json
from datetime import UTC, datetime

from detection_engine.models.alert import Alert
from detection_engine.models.common import LogSource, NormalizedEvent, Severity
from detection_engine.sinks.console import console_sink


def test_console_sink_prints_valid_alert_json(capsys) -> None:
    event = NormalizedEvent(
        event_id="e1",
        timestamp=datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC),
        source=LogSource.AWS_CLOUDTRAIL,
        actor="arn:aws:iam::123456789012:user/bob",
        source_ip=None,
        action="sts:AssumeRole",
        resource=None,
        raw={},
    )
    alert = Alert(
        rule_id="r1", rule_title="Test", severity=Severity.HIGH, description="d", matched_event=event
    )

    console_sink(alert)

    printed = json.loads(capsys.readouterr().out)
    assert printed["rule_id"] == "r1"
