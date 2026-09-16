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
