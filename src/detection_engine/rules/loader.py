"""Load and validate detection rules from a directory of YAML files.

Deliberately isolates failures per-file: a typo in one rule must not take
down every other rule the engine would otherwise have loaded. This is the
same "one bad record can't kill the pipeline" philosophy as event
ingestion, applied to rule content instead of log content.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from detection_engine.rules.schema import DetectionRule


@dataclass(frozen=True)
class RuleLoadError:
    path: Path
    message: str


def load_rules(directory: Path) -> tuple[list[DetectionRule], list[RuleLoadError]]:
    rules: list[DetectionRule] = []
    errors: list[RuleLoadError] = []

    for path in sorted(directory.rglob("*.yml")) + sorted(directory.rglob("*.yaml")):
        try:
            # safe_load, never `load`: rule files are as untrusted as any
            # other input the engine reads, and `yaml.load` can construct
            # arbitrary Python objects via `!!python/object` tags.
            raw = yaml.safe_load(path.read_text())
        except yaml.YAMLError as exc:
            errors.append(RuleLoadError(path, f"invalid YAML: {exc}"))
            continue

        try:
            rules.append(DetectionRule.model_validate(raw))
        except ValidationError as exc:
            errors.append(RuleLoadError(path, str(exc)))

    return rules, errors
