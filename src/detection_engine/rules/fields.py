"""Field-path resolution and selection matching against a NormalizedEvent.

Path syntax (deliberately minimal -- not full JMESPath/JSONPath):

    a.b.c            -- dict traversal: value["a"]["b"]["c"]
    a.b[].c          -- "[]" flattens: for each item in value["a"]["b"],
                        collect item["c"]. Multiple "[]" segments compose.

A bare top-level segment that names a NormalizedEvent attribute (action,
actor, resource, source_ip, source, event_id, timestamp) reads that
attribute directly. Anything else traverses ``event.raw`` from the top,
so rule authors write ``objectRef.resource`` or
``requestParameters.roleArn`` exactly as they appear in the source JSON --
no ``raw.`` prefix needed. This is a simplified stand-in for what a real
Sigma pipeline calls a "field mapping" (taxonomy -> backend field name).
"""

from __future__ import annotations

import re
from typing import Any

from detection_engine.models.common import NormalizedEvent

_NORMALIZED_FIELDS = {
    "event_id",
    "timestamp",
    "source",
    "actor",
    "source_ip",
    "action",
    "resource",
}


def resolve_field_values(event: NormalizedEvent, path: str) -> list[Any]:
    """Return every value reachable at `path`, as a list (0, 1, or many)."""
    segments = path.split(".")
    if len(segments) == 1 and segments[0] in _NORMALIZED_FIELDS:
        return [getattr(event, segments[0])]
    return _walk(event.raw, segments)


def _walk(value: Any, segments: list[str]) -> list[Any]:
    if not segments:
        return [value]
    segment, *rest = segments
    flatten = segment.endswith("[]")
    key = segment[:-2] if flatten else segment

    if not isinstance(value, dict) or key not in value:
        return []
    next_value = value[key]

    if not flatten:
        return _walk(next_value, rest)
    if not isinstance(next_value, list):
        return []
    results: list[Any] = []
    for item in next_value:
        results.extend(_walk(item, rest))
    return results


class UnknownModifierError(ValueError):
    """Raised at rule-load time when a selection uses an unsupported modifier."""


_NUMERIC_COMPARATORS = {
    "gt": lambda actual, candidate: actual > candidate,
    "gte": lambda actual, candidate: actual >= candidate,
    "lt": lambda actual, candidate: actual < candidate,
    "lte": lambda actual, candidate: actual <= candidate,
}


def _apply_modifier(modifier: str, actual: Any, candidate: Any) -> bool:
    """Compare one resolved value against one rule-supplied candidate.

    String modifiers (`contains`/`startswith`/`endswith`) are
    case-insensitive, matching Sigma's default convention -- a deliberate
    trade-off: it reduces false negatives from casing drift (e.g. an ARN
    logged with mixed case by one AWS service and lowercase by another) at
    the cost of being unable to express a case-sensitive match without a
    regex. `eq` and `re` remain case-sensitive/exact.
    """
    if modifier == "eq":
        return bool(actual == candidate)
    if modifier == "contains":
        return isinstance(actual, str) and str(candidate).lower() in actual.lower()
    if modifier == "startswith":
        return isinstance(actual, str) and actual.lower().startswith(str(candidate).lower())
    if modifier == "endswith":
        return isinstance(actual, str) and actual.lower().endswith(str(candidate).lower())
    if modifier == "re":
        return isinstance(actual, str) and re.search(str(candidate), actual) is not None
    if modifier in _NUMERIC_COMPARATORS:
        try:
            return bool(_NUMERIC_COMPARATORS[modifier](actual, candidate))
        except TypeError:
            return False
    raise UnknownModifierError(modifier)


def match_selection(selection: dict[str, Any], event: NormalizedEvent) -> bool:
    """A selection block is an implicit AND across its keys.

    Each key is ``field`` or ``field|modifier``. Each value is either a
    scalar or a list; a list is an implicit OR ("field equals any of
    these"), matching Sigma semantics. The `exists` modifier is special:
    it asserts presence/absence of the path rather than comparing a value.
    """
    for raw_key, expected in selection.items():
        field, _, modifier = raw_key.partition("|")
        modifier = modifier or "eq"
        actual_values = resolve_field_values(event, field)

        if modifier == "exists":
            if bool(actual_values) != bool(expected):
                return False
            continue

        candidates = expected if isinstance(expected, list) else [expected]
        if not any(
            _apply_modifier(modifier, actual, candidate)
            for actual in actual_values
            for candidate in candidates
        ):
            return False
    return True
