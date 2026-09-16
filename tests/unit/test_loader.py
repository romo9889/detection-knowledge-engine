from pathlib import Path

from detection_engine.rules.loader import load_rules

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_real_rules_directory_loads_cleanly(rules_dir: Path) -> None:
    rules, errors = load_rules(rules_dir)
    assert errors == []
    assert {r.id for r in rules} == {
        "aws_sts_assume_role_chaining",
        "k8s_privileged_pod_creation",
        "anomalous_outbound_egress",
    }


def test_bad_condition_reference_is_isolated_as_a_load_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yml"
    bad_file.write_text((FIXTURES / "malformed_rule_bad_condition.yml").read_text())
    rules, errors = load_rules(tmp_path)
    assert rules == []
    assert len(errors) == 1
    assert "undefined selection" in errors[0].message


def test_yaml_syntax_error_is_isolated_as_a_load_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yml"
    bad_file.write_text((FIXTURES / "malformed_rule_bad_yaml.yml").read_text())
    rules, errors = load_rules(tmp_path)
    assert rules == []
    assert len(errors) == 1
    assert "invalid YAML" in errors[0].message


def test_one_bad_rule_does_not_prevent_other_rules_from_loading(tmp_path: Path) -> None:
    (tmp_path / "bad.yml").write_text((FIXTURES / "malformed_rule_bad_condition.yml").read_text())
    (tmp_path / "good.yml").write_text(
        """
id: still_loads
title: x
description: x
level: low
logsource:
  source: aws_cloudtrail
detection:
  selection:
    action: "sts:AssumeRole"
condition: selection
"""
    )
    rules, errors = load_rules(tmp_path)
    assert len(rules) == 1
    assert rules[0].id == "still_loads"
    assert len(errors) == 1


def test_yaml_deserialization_attack_is_rejected_not_executed(tmp_path: Path) -> None:
    """Regression test for the load-time security guarantee: rule files
    are untrusted, so the loader must use yaml.safe_load, never
    yaml.load. A `!!python/object/apply` tag attempting to construct an
    arbitrary Python call must be rejected as invalid YAML, not executed."""
    (tmp_path / "attack.yml").write_text(
        "id: !!python/object/apply:os.system ['echo pwned']\n"
    )
    rules, errors = load_rules(tmp_path)
    assert rules == []
    assert len(errors) == 1
    assert "invalid YAML" in errors[0].message
