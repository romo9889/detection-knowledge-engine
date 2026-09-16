"""Parser and evaluator for Sigma-style `condition:` expressions.

Grammar (lowest to highest precedence, mirroring Python's own and/or/not):

    expr    := or_expr
    or_expr := and_expr ( "or" and_expr )*
    and_expr:= not_expr ( "and" not_expr )*
    not_expr:= "not" not_expr | atom
    atom    := "(" expr ")" | of_expr | IDENT
    of_expr := ( NUMBER | "all" ) "of" PATTERN

`PATTERN` is a selection-block name, optionally with a trailing "*"
wildcard (e.g. "selection_*"), or the literal "them" meaning every
selection block in the rule.

Deliberately hand-rolled rather than `eval()`: condition strings come from
YAML rule files, which are untrusted input from the engine's point of view
(anyone can add a rule to `rules/`). Evaluating untrusted strings with
`eval()` is arbitrary code execution -- unacceptable in a detection engine
of all places. A small AST is barely more code and is fully sandboxed by
construction: it can only do the five things this grammar allows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_*]*|\d+")


class ConditionSyntaxError(ValueError):
    """Raised for a malformed `condition:` string, at rule-load time."""


# --- AST -----------------------------------------------------------------


class ConditionNode:
    """Marker base for AST nodes."""


@dataclass(frozen=True)
class Ref(ConditionNode):
    name: str


@dataclass(frozen=True)
class WildcardOf(ConditionNode):
    count: int | None
    """None means "all"."""
    pattern: str


@dataclass(frozen=True)
class Not(ConditionNode):
    operand: ConditionNode


@dataclass(frozen=True)
class And(ConditionNode):
    left: ConditionNode
    right: ConditionNode


@dataclass(frozen=True)
class Or(ConditionNode):
    left: ConditionNode
    right: ConditionNode


# --- Parser ----------------------------------------------------------------


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0

    def parse(self) -> ConditionNode:
        node = self._or_expr()
        if self._pos != len(self._tokens):
            raise ConditionSyntaxError(f"Unexpected token: {self._peek()!r}")
        return node

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _advance(self) -> str:
        token = self._peek()
        if token is None:
            raise ConditionSyntaxError("Unexpected end of condition")
        self._pos += 1
        return token

    def _expect(self, expected: str) -> None:
        token = self._advance()
        if token != expected:
            raise ConditionSyntaxError(f"Expected {expected!r}, got {token!r}")

    def _or_expr(self) -> ConditionNode:
        node = self._and_expr()
        while self._peek() == "or":
            self._advance()
            node = Or(node, self._and_expr())
        return node

    def _and_expr(self) -> ConditionNode:
        node = self._not_expr()
        while self._peek() == "and":
            self._advance()
            node = And(node, self._not_expr())
        return node

    def _not_expr(self) -> ConditionNode:
        if self._peek() == "not":
            self._advance()
            return Not(self._not_expr())
        return self._atom()

    def _atom(self) -> ConditionNode:
        token = self._peek()
        if token is None:
            raise ConditionSyntaxError("Unexpected end of condition")
        if token == "(":
            self._advance()
            node = self._or_expr()
            self._expect(")")
            return node
        if token == "all" or token.isdigit():
            return self._of_expr()
        # A bare identifier followed by "of" is a count-of-one shorthand,
        # e.g. Sigma does not use this form, but we parse defensively.
        self._advance()
        return Ref(token)

    def _of_expr(self) -> ConditionNode:
        head = self._advance()
        count = None if head == "all" else int(head)
        self._expect("of")
        pattern = self._advance()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\*?|them", pattern):
            raise ConditionSyntaxError(f"Invalid pattern in 'of' expression: {pattern!r}")
        return WildcardOf(count=count, pattern=pattern)


def parse_condition(condition: str) -> ConditionNode:
    tokens = _TOKEN_RE.findall(condition)
    if not tokens:
        raise ConditionSyntaxError("Empty condition")
    return _Parser(tokens).parse()


# --- Evaluation & static analysis ------------------------------------------


def extract_refs(node: ConditionNode) -> set[str]:
    """Names of selection blocks this condition names directly (not via a
    wildcard `of` pattern). Used at rule-load time to catch a typo'd
    reference to a selection block that doesn't exist -- a rule that
    silently never fires is far worse than one that fails to load."""
    match node:
        case Ref(name):
            return {name}
        case Not(operand):
            return extract_refs(operand)
        case And(left, right) | Or(left, right):
            return extract_refs(left) | extract_refs(right)
        case WildcardOf():
            return set()
    raise TypeError(f"Unknown condition node: {node!r}")  # pragma: no cover


def evaluate_condition(node: ConditionNode, selection_results: dict[str, bool]) -> bool:
    match node:
        case Ref(name):
            return selection_results[name]
        case Not(operand):
            return not evaluate_condition(operand, selection_results)
        case And(left, right):
            return evaluate_condition(left, selection_results) and evaluate_condition(
                right, selection_results
            )
        case Or(left, right):
            return evaluate_condition(left, selection_results) or evaluate_condition(
                right, selection_results
            )
        case WildcardOf(count, pattern):
            if pattern == "them":
                matches = list(selection_results.values())
            else:
                matches = [v for k, v in selection_results.items() if fnmatchcase(k, pattern)]
            required = len(matches) if count is None else count
            return sum(matches) >= required
    raise TypeError(f"Unknown condition node: {node!r}")  # pragma: no cover
