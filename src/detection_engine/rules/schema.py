"""Pydantic v2 schema for a detection rule YAML file.

This is the contract between "someone writing a detection" and "the
engine." Validating it strictly at load time (rather than discovering a
typo mid-stream, on live traffic) is the whole point of treating rules as
a first-class, testable artifact instead of ad hoc code.
"""

from __future__ import annotations

from datetime import date as date_type
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from detection_engine.models.common import LogSource, Severity, StrictBaseModel
from detection_engine.rules.condition import ConditionSyntaxError, extract_refs, parse_condition


class Correlation(StrictBaseModel):
    """Stateful aggregation applied on top of events already matched by
    `detection`. See CorrelationTracker in matcher.py for the (currently
    order-sensitive -- see Milestone 3) evaluation semantics.
    """

    type: Literal["value_count"]
    """Only aggregation kind needed for this project's 3 rules: count
    distinct (or total) values of `field` per `group_by` key within
    `window_seconds`. Extending to e.g. `event_count` or `temporal`
    (Sigma's other correlation types) would be a new Literal member plus a
    new branch in CorrelationTracker -- not built until a rule needs it."""
    group_by: str
    field: str
    distinct: bool = True
    gte: int = Field(gt=0)
    window_seconds: int = Field(gt=0)
    max_lateness_seconds: int = Field(default=30, ge=0)
    """How far behind a group key's watermark an event's timestamp may be
    before it's treated as too late to affect the live window (see
    SlidingWindowStore). Defaults to 30s -- generous enough to absorb
    typical multi-source polling/delivery skew without materially
    widening the effective detection window for a 5-minute correlation."""


class LogSourceFilter(StrictBaseModel):
    source: LogSource


class DetectionRule(StrictBaseModel):
    id: str
    title: str
    status: Literal["experimental", "stable", "deprecated"] = "experimental"
    description: str
    author: str | None = None
    date: date_type | None = None
    mitre_techniques: list[str] = Field(default_factory=list, alias="mitre")
    level: Severity
    logsource: LogSourceFilter
    detection: dict[str, dict[str, Any]]
    condition: str
    correlation: Correlation | None = None
    falsepositives: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    @field_validator("detection")
    @classmethod
    def _detection_not_empty(cls, value: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if not value:
            raise ValueError("detection must define at least one selection block")
        for name, block in value.items():
            if not block:
                raise ValueError(f"selection block {name!r} must not be empty")
        return value

    @model_validator(mode="after")
    def _validate_condition(self) -> DetectionRule:
        try:
            ast = parse_condition(self.condition)
        except ConditionSyntaxError as exc:
            raise ValueError(f"invalid condition {self.condition!r}: {exc}") from exc
        unknown = extract_refs(ast) - self.detection.keys()
        if unknown:
            raise ValueError(
                f"condition references undefined selection block(s): {sorted(unknown)}"
            )
        return self
