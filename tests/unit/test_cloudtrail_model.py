from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from detection_engine.models.cloudtrail import CloudTrailEvent
from detection_engine.models.common import LogSource
from tests.conftest import assume_role_record, iam_user_record, open_egress_record

T0 = datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC)


def test_assume_role_record_parses_with_irregular_aliases() -> None:
    """eventID and sourceIPAddress break the generic camelCase convention
    and need explicit alias overrides -- this is the regression test for
    that exact bug caught during Milestone 1 development."""
    record = assume_role_record(
        "arn:aws:sts::123456789012:assumed-role/Dev/j",
        "arn:aws:iam::123456789012:role/Admin",
        T0,
    )
    event = CloudTrailEvent.model_validate(record)
    assert event.event_id == record["eventID"]
    assert event.source_ip_address == record["sourceIPAddress"]


def test_unknown_fields_do_not_break_parsing() -> None:
    """AWS adds CloudTrail fields without notice; extra="allow" must tolerate
    an entirely new top-level field."""
    record = assume_role_record("arn:x", "arn:y", T0)
    record["tlsDetails"] = {"tlsVersion": "TLSv1.3", "cipherSuite": "..."}
    event = CloudTrailEvent.model_validate(record)
    assert event.model_extra is not None
    assert "tlsDetails" in event.model_extra


@pytest.mark.parametrize("missing_field", ["eventID", "eventTime", "eventName", "userIdentity"])
def test_missing_required_field_raises(missing_field: str) -> None:
    record = assume_role_record("arn:x", "arn:y", T0)
    del record[missing_field]
    with pytest.raises(ValidationError):
        CloudTrailEvent.model_validate(record)


def test_sparse_iam_user_identity_has_no_session_context() -> None:
    """An IAMUser identity and an AssumedRole identity share almost no
    fields -- IAMUser must validate fine with `session_context` absent."""
    record = iam_user_record("arn:aws:iam::123456789012:user/bob", "DescribeInstances", T0)
    event = CloudTrailEvent.model_validate(record)
    assert event.user_identity.session_context is None
    assert event.user_identity.type == "IAMUser"


def test_to_normalized_extracts_chained_role_arn_from_response_elements() -> None:
    record = assume_role_record(
        "arn:aws:sts::123456789012:assumed-role/Dev/j",
        "arn:aws:iam::123456789012:role/Admin",
        T0,
    )
    normalized = CloudTrailEvent.model_validate(record).to_normalized()
    assert normalized.source == LogSource.AWS_CLOUDTRAIL
    assert normalized.action == "sts:AssumeRole"
    assert normalized.resource == "arn:aws:iam::123456789012:role/Admin/session"
    assert normalized.actor == "arn:aws:sts::123456789012:assumed-role/Dev/j"


def test_to_normalized_falls_back_to_request_role_arn_without_response_elements() -> None:
    """`_infer_resource` should still find a resource when the call errored
    before AWS could populate `responseElements` (e.g. AccessDenied)."""
    record = assume_role_record("arn:x", "arn:aws:iam::123456789012:role/Target", T0)
    del record["responseElements"]
    normalized = CloudTrailEvent.model_validate(record).to_normalized()
    assert normalized.resource == "arn:aws:iam::123456789012:role/Target"


def test_open_egress_record_nested_path_survives_roundtrip() -> None:
    record = open_egress_record(T0, cidr="0.0.0.0/0")
    event = CloudTrailEvent.model_validate(record)
    ip_ranges = event.request_parameters["ipPermissions"]["items"][0]["ipRanges"]["items"]
    assert ip_ranges[0]["cidrIp"] == "0.0.0.0/0"
