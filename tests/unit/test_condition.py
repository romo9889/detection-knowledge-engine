import pytest

from detection_engine.rules.condition import (
    And,
    ConditionSyntaxError,
    Not,
    Or,
    Ref,
    WildcardOf,
    evaluate_condition,
    extract_refs,
    parse_condition,
)


def test_bare_reference() -> None:
    assert parse_condition("selection") == Ref("selection")


def test_and_or_precedence_matches_python_semantics() -> None:
    """"a or b and c" must parse as "a or (b and c)" -- `and` binds tighter
    than `or`, mirroring Python's own operator precedence."""
    node = parse_condition("a or b and c")
    assert node == Or(Ref("a"), And(Ref("b"), Ref("c")))


def test_not_binds_tighter_than_and() -> None:
    node = parse_condition("not a and b")
    assert node == And(Not(Ref("a")), Ref("b"))


def test_parentheses_override_precedence() -> None:
    node = parse_condition("(a or b) and not c")
    assert node == And(Or(Ref("a"), Ref("b")), Not(Ref("c")))


def test_wildcard_of_count() -> None:
    assert parse_condition("1 of selection_*") == WildcardOf(count=1, pattern="selection_*")


def test_wildcard_all_of_them() -> None:
    assert parse_condition("all of them") == WildcardOf(count=None, pattern="them")


@pytest.mark.parametrize(
    "bad_condition",
    ["", "(a and b", "a and", "2 of 1bad*", "a or or b", "1 selection_a"],
)
def test_syntax_errors_raise_condition_syntax_error(bad_condition: str) -> None:
    with pytest.raises(ConditionSyntaxError):
        parse_condition(bad_condition)


def test_of_expr_requires_literal_of_keyword() -> None:
    """"1 selection_a" (missing the "of" keyword) exercises `_expect`'s
    mismatch branch specifically, distinct from running out of tokens."""
    with pytest.raises(ConditionSyntaxError, match="Expected 'of'"):
        parse_condition("1 selection_a")


def test_extract_refs_ignores_wildcard_patterns() -> None:
    """Only bare selection-name references are checked against the
    detection block at rule-load time; wildcard/"them" patterns are
    resolved dynamically against whatever selections exist and can't be
    statically validated the same way."""
    node = parse_condition("selection_a and 1 of selection_b_*")
    assert extract_refs(node) == {"selection_a"}


def test_extract_refs_descends_through_not() -> None:
    node = parse_condition("not selection_a and selection_b")
    assert extract_refs(node) == {"selection_a", "selection_b"}


@pytest.mark.parametrize(
    ("condition", "results", "expected"),
    [
        ("a and b", {"a": True, "b": False}, False),
        ("a or b", {"a": True, "b": False}, True),
        ("not a", {"a": True}, False),
        ("1 of selection_*", {"selection_a": False, "selection_b": True}, True),
        ("all of selection_*", {"selection_a": True, "selection_b": False}, False),
        ("all of them", {"a": True, "b": True}, True),
    ],
)
def test_evaluate_condition(condition: str, results: dict[str, bool], expected: bool) -> None:
    assert evaluate_condition(parse_condition(condition), results) is expected
