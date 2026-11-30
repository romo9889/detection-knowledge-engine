"""Shared factories for building realistic CloudTrail/K8s payloads in tests.

Centralizing these as parameterized functions (rather than each test file
hand-rolling its own literal JSON dict) means a schema change touches a
handful of factories here, not dozens of scattered test literals.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"


@pytest.fixture
def rules_dir() -> Path:
    return RULES_DIR


def assume_role_record(
    actor_arn: str,
    role_arn: str,
    t: datetime,
    *,
    account_id: str = "123456789012",
    event_id: str | None = None,
) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventID": event_id or f"evt-{role_arn}-{t.isoformat()}",
        "eventTime": t.isoformat(),
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "eventType": "AwsApiCall",
        "sourceIPAddress": "203.0.113.5",
        "userIdentity": {
            "type": "AssumedRole",
            "arn": actor_arn,
            "accountId": account_id,
        },
        "requestParameters": {"roleArn": role_arn},
        "responseElements": {"assumedRoleUser": {"arn": f"{role_arn}/session"}},
    }


def iam_user_record(arn: str, event_name: str, t: datetime) -> dict[str, Any]:
    """A benign, non-AssumeRole CloudTrail record from a plain IAM user."""
    return {
        "eventVersion": "1.08",
        "eventID": f"evt-{event_name}-{t.isoformat()}",
        "eventTime": t.isoformat(),
        "eventSource": "ec2.amazonaws.com",
        "eventName": event_name,
        "eventType": "AwsApiCall",
        "sourceIPAddress": "198.51.100.7",
        "userIdentity": {"type": "IAMUser", "arn": arn, "accountId": "123456789012"},
    }


def open_egress_record(t: datetime, cidr: str = "0.0.0.0/0") -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventID": f"evt-egress-{t.isoformat()}",
        "eventTime": t.isoformat(),
        "eventSource": "ec2.amazonaws.com",
        "eventName": "AuthorizeSecurityGroupEgress",
        "eventType": "AwsApiCall",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/bob"},
        "requestParameters": {
            "ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": cidr}]}}]}
        },
    }


def k8s_pod_record(
    t: datetime,
    *,
    username: str = "alice",
    request_object: dict[str, Any] | None = None,
    resource: str = "pods",
) -> dict[str, Any]:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": f"audit-{t.isoformat()}",
        "stage": "ResponseComplete",
        "requestURI": f"/api/v1/namespaces/default/{resource}",
        "verb": "create",
        "user": {"username": username},
        "objectRef": {"resource": resource, "namespace": "default", "name": "x"},
        "requestObject": request_object or {},
        "requestReceivedTimestamp": t.isoformat(),
        "stageTimestamp": t.isoformat(),
    }


# ---------------------------------------------------------------------------
# Fixtures for the knowledge / AI / API layers (Milestones 6-9).
#
# Every one of these is in-memory and offline: no SQLite file is written, no
# model is contacted, no port is bound. A test suite that needed a running
# Ollama would be a test suite nobody runs.
# ---------------------------------------------------------------------------


@pytest.fixture
def knowledge_store():  # type: ignore[no-untyped-def]
    """An empty, in-memory knowledge base."""
    from detection_engine.knowledge.db import Database
    from detection_engine.knowledge.repository import KnowledgeStore

    store = KnowledgeStore(Database(":memory:"))
    yield store
    store.db.close()


@pytest.fixture
def seeded_store(knowledge_store):  # type: ignore[no-untyped-def]
    """Knowledge base with the shipped playbooks, contacts and articles."""
    from detection_engine.knowledge.seed import seed_knowledge_base

    seed_knowledge_base(knowledge_store)
    return knowledge_store


@pytest.fixture
def sample_alert():  # type: ignore[no-untyped-def]
    """An Alert as the rule engine would emit it for the K8s rule."""
    from datetime import UTC, datetime

    from detection_engine.models.alert import Alert
    from detection_engine.models.common import LogSource, NormalizedEvent, Severity

    event = NormalizedEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 11, 26, 10, 0, tzinfo=UTC),
        source=LogSource.K8S_AUDIT,
        actor="system:serviceaccount:default:compromised-sa",
        source_ip="10.0.0.5",
        action="k8s:pods:create",
        resource="default/pods/innocuous-looking-pod",
        raw={"verb": "create", "objectRef": {"resource": "pods"}},
    )
    return Alert(
        rule_id="k8s_privileged_pod_creation",
        rule_title="Privileged Pod, HostPath Mount, or Cluster-Admin Binding Created",
        severity=Severity.HIGH,
        mitre_techniques=["T1610", "T1611"],
        description="Detects creation of a privileged Pod.",
        matched_event=event,
        context={},
        tags=["privilege_escalation", "container_escape"],
    )


@pytest.fixture
def sample_log_dir(tmp_path):  # type: ignore[no-untyped-def]
    """Generate the ndjson the scan endpoint reads, into a temp directory.

    Deliberately *generated* rather than read from `data/samples/`: that
    directory is gitignored build output, so depending on it would make the
    suite pass on a machine that had run the generator and fail on a fresh
    clone or in CI. Tests should not rely on artifacts that are not in the
    repository.

    The generator is seeded, so the record set -- and therefore the exact
    alerts the engine produces from it -- is identical on every run.
    """
    import json
    import random
    from datetime import UTC, datetime

    from generate_synthetic_logs import generate

    out_dir = tmp_path / "samples"
    out_dir.mkdir()
    aws, k8s = generate(
        rng=random.Random(42),
        benign_aws_count=200,
        benign_k8s_count=200,
        inject="all",
        start=datetime(2026, 1, 1, tzinfo=UTC),
    )
    for name, records in (("cloudtrail.ndjson", aws), ("k8s_audit.ndjson", k8s)):
        (out_dir / name).write_text("".join(json.dumps(r) + "\n" for r in records))
    return out_dir


@pytest.fixture
def api_client(tmp_path, sample_log_dir):  # type: ignore[no-untyped-def]
    """A TestClient over the full API, backed by an in-memory database.

    Uses the template (no-model) LLM so assistant endpoints are exercised
    deterministically and without a network call.
    """
    from fastapi.testclient import TestClient

    from detection_engine.ai.llm import TemplateClient
    from detection_engine.api.app import create_app
    from detection_engine.api.deps import build_state

    rules_target = tmp_path / "rules"
    rules_target.mkdir()
    for src in RULES_DIR.rglob("*.yml"):
        (rules_target / src.name).write_text(src.read_text())

    state = build_state(
        db_path=":memory:",
        rules_dir=rules_target,
        data_dir=sample_log_dir,
        llm=TemplateClient(),
    )
    with TestClient(create_app(state)) as client:
        yield client
    state.store.db.close()


@pytest.fixture
def giver_headers() -> dict[str, str]:
    return {"X-User-Name": "senior", "X-User-Role": "knowledge_giver"}


@pytest.fixture
def winner_headers() -> dict[str, str]:
    return {"X-User-Name": "junior", "X-User-Role": "knowledge_winner"}
