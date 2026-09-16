import pytest
from pydantic import ValidationError

from detection_engine.rules.schema import DetectionRule

VALID_RULE = {
    "id": "test_rule",
    "title": "Test Rule",
    "description": "desc",
    "level": "high",
    "logsource": {"source": "aws_cloudtrail"},
    "detection": {"selection": {"action": "sts:AssumeRole"}},
    "condition": "selection",
}


def test_valid_rule_parses() -> None:
    rule = DetectionRule.model_validate(VALID_RULE)
    assert rule.id == "test_rule"
    assert rule.correlation is None


def test_condition_referencing_undefined_selection_raises_at_load_time() -> None:
    """A typo'd condition must fail to load rather than silently compile
    into a rule that can never fire."""
    bad = {**VALID_RULE, "condition": "selction"}
    with pytest.raises(ValidationError, match="undefined selection"):
        DetectionRule.model_validate(bad)


def test_empty_detection_block_rejected() -> None:
    bad = {**VALID_RULE, "detection": {"selection": {}}}
    with pytest.raises(ValidationError):
        DetectionRule.model_validate(bad)


def test_no_selection_blocks_at_all_rejected() -> None:
    bad = {**VALID_RULE, "detection": {}}
    with pytest.raises(ValidationError):
        DetectionRule.model_validate(bad)


def test_unknown_top_level_field_rejected() -> None:
    """Rule schema is authored by us end-to-end -- extra="forbid" catches a
    typo'd key (e.g. "sevrity") rather than silently ignoring it."""
    bad = {**VALID_RULE, "sevrity": "high"}
    with pytest.raises(ValidationError):
        DetectionRule.model_validate(bad)


def test_correlation_defaults_max_lateness() -> None:
    with_correlation = {
        **VALID_RULE,
        "correlation": {
            "type": "value_count",
            "group_by": "actor",
            "field": "resource",
            "gte": 3,
            "window_seconds": 300,
        },
    }
    rule = DetectionRule.model_validate(with_correlation)
    assert rule.correlation is not None
    assert rule.correlation.max_lateness_seconds == 30
    assert rule.correlation.distinct is True


def test_invalid_condition_syntax_rejected() -> None:
    bad = {**VALID_RULE, "condition": "selection and"}
    with pytest.raises(ValidationError, match="invalid condition"):
        DetectionRule.model_validate(bad)
