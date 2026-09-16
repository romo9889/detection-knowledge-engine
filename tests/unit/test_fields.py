from datetime import UTC, datetime

import pytest

from detection_engine.models.common import LogSource, NormalizedEvent
from detection_engine.rules.fields import (
    UnknownModifierError,
    match_selection,
    resolve_field_values,
)


def _event(raw: dict) -> NormalizedEvent:
    return NormalizedEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC),
        source=LogSource.AWS_CLOUDTRAIL,
        actor="arn:aws:iam::123456789012:user/bob",
        source_ip="203.0.113.5",
        action="sts:AssumeRole",
        resource=None,
        raw=raw,
    )


def test_resolve_normalized_field_reads_attribute_directly() -> None:
    event = _event({})
    assert resolve_field_values(event, "action") == ["sts:AssumeRole"]
    assert resolve_field_values(event, "actor") == ["arn:aws:iam::123456789012:user/bob"]


def test_resolve_dotted_path_into_raw() -> None:
    event = _event({"requestParameters": {"roleArn": "arn:aws:iam::1:role/X"}})
    assert resolve_field_values(event, "requestParameters.roleArn") == ["arn:aws:iam::1:role/X"]


def test_resolve_missing_path_returns_empty_list() -> None:
    event = _event({"a": {"b": 1}})
    assert resolve_field_values(event, "a.c.d") == []
    assert resolve_field_values(event, "does.not.exist") == []


def test_resolve_single_flatten() -> None:
    event = _event({"items": [{"cidr": "10.0.0.0/8"}, {"cidr": "0.0.0.0/0"}]})
    assert resolve_field_values(event, "items[].cidr") == ["10.0.0.0/8", "0.0.0.0/0"]


def test_resolve_nested_double_flatten() -> None:
    """Mirrors the real shape used by the egress rule: a list of security
    group rules, each containing its own list of CIDR entries."""
    event = _event(
        {
            "ipPermissions": {
                "items": [
                    {"ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}},
                    {"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}, {"cidrIp": "192.168.0.0/16"}]}},
                ]
            }
        }
    )
    values = resolve_field_values(event, "ipPermissions.items[].ipRanges.items[].cidrIp")
    assert values == ["10.0.0.0/8", "0.0.0.0/0", "192.168.0.0/16"]


def test_resolve_flatten_over_non_list_returns_empty() -> None:
    event = _event({"items": {"not": "a list"}})
    assert resolve_field_values(event, "items[].x") == []


@pytest.mark.parametrize(
    ("selection", "raw", "expected"),
    [
        ({"action": "sts:AssumeRole"}, {}, True),
        ({"action": "sts:Other"}, {}, False),
        ({"action": ["sts:Other", "sts:AssumeRole"]}, {}, True),  # list = OR
        ({"a|contains": "MID"}, {"a": "prefix-MIDDLE-suffix"}, True),
        ({"a|contains": "mid"}, {"a": "prefix-MIDDLE-suffix"}, True),  # case-insensitive
        ({"a|startswith": "prefix"}, {"a": "prefix-x"}, True),
        ({"a|endswith": "suffix"}, {"a": "x-suffix"}, True),
        ({"a|re": r"^\d{3}-\d{4}$"}, {"a": "555-1234"}, True),
        ({"a|re": r"^\d{3}-\d{4}$"}, {"a": "not-a-match"}, False),
        ({"a|gte": 3}, {"a": 5}, True),
        ({"a|gte": 3}, {"a": 2}, False),
        ({"a|lte": 3}, {"a": 2}, True),
        ({"a|exists": True}, {"a": "present"}, True),
        ({"a|exists": True}, {}, False),
        ({"a|exists": False}, {}, True),
    ],
)
def test_match_selection_modifiers(selection: dict, raw: dict, expected: bool) -> None:
    assert match_selection(selection, _event(raw)) is expected


def test_match_selection_is_and_across_fields() -> None:
    selection = {"action": "sts:AssumeRole", "a": "yes"}
    assert match_selection(selection, _event({"a": "yes"})) is True
    assert match_selection(selection, _event({"a": "no"})) is False


def test_match_selection_numeric_comparator_type_mismatch_is_false_not_raise() -> None:
    """A `gte` modifier against a non-numeric actual value (e.g. a rule
    author pointing it at a string field by mistake) must fail the
    selection quietly, not crash the whole evaluation of every other rule."""
    assert match_selection({"a|gte": 3}, _event({"a": "not-a-number"})) is False


def test_unknown_modifier_raises() -> None:
    with pytest.raises(UnknownModifierError):
        match_selection({"a|bogus": 1}, _event({"a": 1}))
