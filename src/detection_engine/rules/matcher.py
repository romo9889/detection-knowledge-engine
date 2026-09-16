"""Wires selection matching + condition evaluation + correlation together
into a RuleEngine that turns one NormalizedEvent into zero or more Alerts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from detection_engine.models.alert import Alert
from detection_engine.models.common import NormalizedEvent
from detection_engine.rules.condition import ConditionNode, evaluate_condition, parse_condition
from detection_engine.rules.fields import match_selection, resolve_field_values
from detection_engine.rules.schema import Correlation, DetectionRule
from detection_engine.state.window import SlidingWindowStore


class CorrelationTracker:
    """Rule-level adapter over a generic SlidingWindowStore: resolves the
    `group_by`/`field` paths from the rule config, delegates the actual
    window/eviction/lateness mechanics (see state/window.py), and decides
    whether the current count clears the rule's `gte` threshold.
    """

    def __init__(self, config: Correlation) -> None:
        self._config = config
        self._store = SlidingWindowStore(config.window_seconds, config.max_lateness_seconds)

    def update(self, event: NormalizedEvent) -> dict[str, Any] | None:
        group_values = resolve_field_values(event, self._config.group_by)
        field_values = resolve_field_values(event, self._config.field)
        if not group_values or not field_values:
            return None

        group_key = str(group_values[0])
        result = self._store.add(group_key, event.timestamp, field_values[0])

        counted = set(result.values) if self._config.distinct else result.values
        count = len(counted)
        if count < self._config.gte:
            return None
        return {
            "group_key": group_key,
            "count": count,
            "window_seconds": self._config.window_seconds,
            "values": sorted(str(v) for v in counted),
            "late_event_count": result.late_event_count,
        }


@dataclass
class _CompiledRule:
    rule: DetectionRule
    condition_ast: ConditionNode
    correlation_tracker: CorrelationTracker | None = field(default=None)


class RuleEngine:
    """Loads a fixed rule set once, then evaluates events against it.

    Rules are compiled (condition parsed, correlation tracker allocated)
    at construction time rather than per-event -- YAML parsing and
    condition parsing are the expensive parts, and a streaming pipeline
    (Milestone 3) may see millions of events per rule set lifetime.
    """

    def __init__(self, rules: list[DetectionRule]) -> None:
        self._compiled = [
            _CompiledRule(
                rule=rule,
                condition_ast=parse_condition(rule.condition),
                correlation_tracker=CorrelationTracker(rule.correlation)
                if rule.correlation
                else None,
            )
            for rule in rules
        ]

    def evaluate(self, event: NormalizedEvent) -> list[Alert]:
        alerts: list[Alert] = []
        for compiled in self._compiled:
            if compiled.rule.logsource.source != event.source:
                continue

            selection_results = {
                name: match_selection(block, event)
                for name, block in compiled.rule.detection.items()
            }
            if not evaluate_condition(compiled.condition_ast, selection_results):
                continue

            context: dict[str, Any] = {}
            if compiled.correlation_tracker is not None:
                aggregate = compiled.correlation_tracker.update(event)
                if aggregate is None:
                    continue
                context = aggregate

            alerts.append(self._build_alert(compiled.rule, event, context))
        return alerts

    @staticmethod
    def _build_alert(rule: DetectionRule, event: NormalizedEvent, context: dict[str, Any]) -> Alert:
        return Alert(
            rule_id=rule.id,
            rule_title=rule.title,
            severity=rule.level,
            mitre_techniques=rule.mitre_techniques,
            description=rule.description,
            matched_event=event,
            context=context,
            tags=rule.tags,
        )
