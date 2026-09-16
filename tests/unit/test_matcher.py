from datetime import UTC, datetime, timedelta
from pathlib import Path

from detection_engine.models.cloudtrail import CloudTrailEvent
from detection_engine.models.k8s_audit import K8sAuditEvent
from detection_engine.rules.loader import load_rules
from detection_engine.rules.matcher import RuleEngine
from tests.conftest import assume_role_record, iam_user_record, k8s_pod_record, open_egress_record

T0 = datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC)


def _engine(rules_dir: Path) -> RuleEngine:
    rules, errors = load_rules(rules_dir)
    assert errors == []
    return RuleEngine(rules)


def test_benign_iam_action_triggers_nothing(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = CloudTrailEvent.model_validate(
        iam_user_record("arn:aws:iam::123456789012:user/bob", "DescribeInstances", T0)
    ).to_normalized()
    assert engine.evaluate(event) == []


def test_assume_role_chaining_fires_on_third_distinct_role(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    actor = "arn:aws:sts::123456789012:assumed-role/Dev/jdoe"
    alerts = []
    for i, role in enumerate(["RoleA", "RoleB", "RoleC"]):
        event = CloudTrailEvent.model_validate(
            assume_role_record(actor, f"arn:aws:iam::123456789012:role/{role}", T0 + timedelta(seconds=i * 30))
        ).to_normalized()
        alerts.extend(engine.evaluate(event))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "aws_sts_assume_role_chaining"
    assert alerts[0].context["count"] == 3


def test_assume_role_chaining_does_not_fire_on_repeated_same_role(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    actor = "arn:aws:sts::123456789012:assumed-role/Dev/jdoe"
    alerts = []
    for i in range(5):
        event = CloudTrailEvent.model_validate(
            assume_role_record(actor, "arn:aws:iam::123456789012:role/RoleA", T0 + timedelta(seconds=i * 10))
        ).to_normalized()
        alerts.extend(engine.evaluate(event))
    assert alerts == []


def test_assume_role_chaining_respects_window_boundary(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    actor = "arn:aws:sts::123456789012:assumed-role/Dev/jdoe"
    alerts = []
    for i, role in enumerate(["RoleA", "RoleB", "RoleC"]):
        event = CloudTrailEvent.model_validate(
            assume_role_record(actor, f"arn:aws:iam::123456789012:role/{role}", T0 + timedelta(minutes=i * 3))
        ).to_normalized()
        alerts.extend(engine.evaluate(event))
    assert alerts == [], "3 role hops spread over 6 minutes exceed the 5-minute window"


def test_privileged_pod_fires(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = K8sAuditEvent.model_validate(
        k8s_pod_record(T0, request_object={"spec": {"containers": [{"securityContext": {"privileged": True}}]}})
    ).to_normalized()
    alerts = engine.evaluate(event)
    assert len(alerts) == 1 and alerts[0].rule_id == "k8s_privileged_pod_creation"


def test_non_privileged_pod_does_not_fire(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = K8sAuditEvent.model_validate(
        k8s_pod_record(T0, request_object={"spec": {"containers": [{"securityContext": {"privileged": False}}]}})
    ).to_normalized()
    assert engine.evaluate(event) == []


def test_cluster_admin_binding_fires(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = K8sAuditEvent.model_validate(
        k8s_pod_record(
            T0,
            request_object={"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}},
            resource="clusterrolebindings",
        )
    ).to_normalized()
    alerts = engine.evaluate(event)
    assert len(alerts) == 1 and alerts[0].rule_id == "k8s_privileged_pod_creation"


def test_open_egress_security_group_fires(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = CloudTrailEvent.model_validate(open_egress_record(T0, cidr="0.0.0.0/0")).to_normalized()
    alerts = engine.evaluate(event)
    assert len(alerts) == 1 and alerts[0].rule_id == "anomalous_outbound_egress"


def test_scoped_egress_security_group_does_not_fire(rules_dir: Path) -> None:
    engine = _engine(rules_dir)
    event = CloudTrailEvent.model_validate(open_egress_record(T0, cidr="10.0.0.0/16")).to_normalized()
    assert engine.evaluate(event) == []


def test_k8s_event_is_never_evaluated_against_aws_only_rules(rules_dir: Path) -> None:
    """logsource filtering must prevent an AssumeRole-shaped k8s username
    or a coincidentally-matching field from ever reaching an AWS rule's
    selection matching."""
    engine = _engine(rules_dir)
    event = K8sAuditEvent.model_validate(
        k8s_pod_record(T0, username="sts:AssumeRole")  # deliberately provocative value
    ).to_normalized()
    alerts = engine.evaluate(event)
    assert all(a.rule_id != "aws_sts_assume_role_chaining" for a in alerts)
