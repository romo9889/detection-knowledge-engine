#!/usr/bin/env python3
"""Generate synthetic CloudTrail / K8s audit ndjson logs for local testing
and the docker-compose demo (Milestone 5).

Produces two independent ndjson streams (one per log source) containing a
configurable amount of benign background traffic, plus optional injected
attack scenarios that are designed to trip exactly the three rules under
`rules/`. A fixed `--seed` makes output fully reproducible -- useful both
for CI (deterministic test fixtures) and for reliably reproducing a demo.

This is intentionally a standalone script, not part of the installed
`detection_engine` package: it produces test/demo data, it isn't part of
the detection engine itself, and keeping it out of `src/` means it's never
mistakenly imported into a "real" ingestion path.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

BENIGN_ACTORS = [
    "arn:aws:iam::123456789012:user/alice",
    "arn:aws:iam::123456789012:user/bob",
    "arn:aws:sts::123456789012:assumed-role/CI-Deploy/pipeline-run-42",
]
BENIGN_AWS_ACTIONS = [
    ("ec2.amazonaws.com", "DescribeInstances"),
    ("s3.amazonaws.com", "GetObject"),
    ("s3.amazonaws.com", "PutObject"),
    ("iam.amazonaws.com", "GetUser"),
    ("cloudwatch.amazonaws.com", "PutMetricData"),
]
BENIGN_K8S_USERS = ["alice", "bob", "system:serviceaccount:default:ci-runner"]
BENIGN_K8S_VERBS_RESOURCES = [
    ("get", "pods"),
    ("list", "services"),
    ("create", "configmaps"),
    ("update", "deployments"),
]


def _iso(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def benign_aws_record(rng: random.Random, t: datetime) -> dict[str, Any]:
    source, action = rng.choice(BENIGN_AWS_ACTIONS)
    return {
        "eventVersion": "1.08",
        "eventID": f"evt-{rng.randbytes(8).hex()}",
        "eventTime": _iso(t),
        "eventSource": source,
        "eventName": action,
        "eventType": "AwsApiCall",
        "sourceIPAddress": f"198.51.100.{rng.randint(1, 254)}",
        "userIdentity": {"type": "IAMUser", "arn": rng.choice(BENIGN_ACTORS), "accountId": "123456789012"},
    }


def benign_k8s_record(rng: random.Random, t: datetime) -> dict[str, Any]:
    verb, resource = rng.choice(BENIGN_K8S_VERBS_RESOURCES)
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": f"audit-{rng.randbytes(8).hex()}",
        "stage": "ResponseComplete",
        "requestURI": f"/api/v1/namespaces/default/{resource}",
        "verb": verb,
        "user": {"username": rng.choice(BENIGN_K8S_USERS)},
        "objectRef": {"resource": resource, "namespace": "default", "name": f"obj-{rng.randint(1, 999)}"},
        "requestObject": {},
        "requestReceivedTimestamp": _iso(t),
        "stageTimestamp": _iso(t),
    }


def inject_assume_role_chaining(rng: random.Random, start: datetime) -> list[dict[str, Any]]:
    """3 distinct role hops within 2 minutes -- comfortably inside the
    rule's 5-minute window, for a deterministic true positive."""
    actor = "arn:aws:sts::123456789012:assumed-role/DevRole/attacker-session"
    records = []
    for i, role in enumerate(["ReadOnlyRole", "PowerUserRole", "AdminRole"]):
        t = start + timedelta(seconds=i * 40)
        records.append(
            {
                "eventVersion": "1.08",
                "eventID": f"evt-chain-{i}-{rng.randbytes(4).hex()}",
                "eventTime": _iso(t),
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "eventType": "AwsApiCall",
                "sourceIPAddress": "203.0.113.99",
                "userIdentity": {"type": "AssumedRole", "arn": actor, "accountId": "123456789012"},
                "requestParameters": {"roleArn": f"arn:aws:iam::123456789012:role/{role}"},
                "responseElements": {
                    "assumedRoleUser": {"arn": f"arn:aws:iam::123456789012:role/{role}/session"}
                },
            }
        )
    return records


def inject_privileged_pod(rng: random.Random, t: datetime) -> dict[str, Any]:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": f"audit-attack-{rng.randbytes(8).hex()}",
        "stage": "ResponseComplete",
        "requestURI": "/api/v1/namespaces/default/pods",
        "verb": "create",
        "user": {"username": "compromised-sa"},
        "objectRef": {"resource": "pods", "namespace": "default", "name": "innocuous-looking-pod"},
        "requestObject": {"spec": {"containers": [{"securityContext": {"privileged": True}}]}},
        "requestReceivedTimestamp": _iso(t),
        "stageTimestamp": _iso(t),
    }


def inject_open_egress(rng: random.Random, t: datetime) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventID": f"evt-egress-{rng.randbytes(8).hex()}",
        "eventTime": _iso(t),
        "eventSource": "ec2.amazonaws.com",
        "eventName": "AuthorizeSecurityGroupEgress",
        "eventType": "AwsApiCall",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/bob"},
        "requestParameters": {
            "ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}
        },
    }


def generate(
    rng: random.Random,
    benign_aws_count: int,
    benign_k8s_count: int,
    inject: str,
    start: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    aws_records = [
        benign_aws_record(rng, start + timedelta(seconds=rng.uniform(0, 3600)))
        for _ in range(benign_aws_count)
    ]
    k8s_records = [
        benign_k8s_record(rng, start + timedelta(seconds=rng.uniform(0, 3600)))
        for _ in range(benign_k8s_count)
    ]

    if inject in ("all", "assume_role_chain"):
        aws_records.extend(inject_assume_role_chaining(rng, start + timedelta(seconds=1800)))
    if inject in ("all", "open_egress"):
        aws_records.append(inject_open_egress(rng, start + timedelta(seconds=1900)))
    if inject in ("all", "privileged_pod"):
        k8s_records.append(inject_privileged_pod(rng, start + timedelta(seconds=1800)))

    aws_records.sort(key=lambda r: r["eventTime"])
    k8s_records.sort(key=lambda r: r["stageTimestamp"])
    return aws_records, k8s_records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign-aws-count", type=int, default=200)
    parser.add_argument("--benign-k8s-count", type=int, default=200)
    parser.add_argument(
        "--inject",
        choices=["all", "assume_role_chain", "privileged_pod", "open_egress", "none"],
        default="all",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("data/samples"))
    args = parser.parse_args()

    rng = random.Random(args.seed)
    start = datetime(2026, 9, 17, 9, 0, 0, tzinfo=UTC)
    aws_records, k8s_records = generate(
        rng, args.benign_aws_count, args.benign_k8s_count, args.inject, start
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "cloudtrail.ndjson").write_text(
        "\n".join(json.dumps(r) for r in aws_records) + "\n"
    )
    (args.out_dir / "k8s_audit.ndjson").write_text(
        "\n".join(json.dumps(r) for r in k8s_records) + "\n"
    )
    print(
        f"Wrote {len(aws_records)} CloudTrail record(s) and {len(k8s_records)} "
        f"K8s audit record(s) to {args.out_dir} (seed={args.seed}, inject={args.inject})"
    )


if __name__ == "__main__":
    main()
