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
import itertools
import json
import random
import time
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


def run_live(
    rng: random.Random,
    out_dir: Path,
    inject: str,
    interval_seconds: float,
    attack_every_seconds: float,
) -> None:
    """Run forever, appending one benign record per source every
    `interval_seconds` and cycling through the requested attack
    scenario(s) every `attack_every_seconds` -- this is what gives the
    docker-compose demo (Milestone 5) a genuinely live-growing file for
    the engine's `follow_ndjson` to tail, rather than a static batch.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    # This directory is a shared Docker volume (see docker-compose.yml):
    # whichever container's process creates it first determines its
    # owner, and the engine container runs as a non-root user. World-
    # writable is the simplest way to make startup order-independent
    # without matching UIDs across images -- acceptable for a local,
    # single-host demo; a real deployment wouldn't share a writable
    # filesystem between services at all (see README).
    out_dir.chmod(0o777)
    aws_path = out_dir / "cloudtrail.ndjson"
    k8s_path = out_dir / "k8s_audit.ndjson"
    aws_path.touch()
    k8s_path.touch()

    scenarios = {"assume_role_chain", "privileged_pod", "open_egress"}
    active = scenarios if inject == "all" else ({inject} if inject != "none" else set())
    attack_cycle = itertools.cycle(sorted(active)) if active else None

    next_attack_at = time.monotonic() + attack_every_seconds
    print(f"[generator] live mode: writing to {out_dir}, injecting {active or 'nothing'}")
    while True:
        now = datetime.now(UTC)
        with aws_path.open("a") as handle:
            handle.write(json.dumps(benign_aws_record(rng, now)) + "\n")
        with k8s_path.open("a") as handle:
            handle.write(json.dumps(benign_k8s_record(rng, now)) + "\n")

        if attack_cycle is not None and time.monotonic() >= next_attack_at:
            kind = next(attack_cycle)
            print(f"[generator] injecting attack scenario: {kind}")
            if kind == "assume_role_chain":
                with aws_path.open("a") as handle:
                    for record in inject_assume_role_chaining(rng, now):
                        handle.write(json.dumps(record) + "\n")
            elif kind == "open_egress":
                with aws_path.open("a") as handle:
                    handle.write(json.dumps(inject_open_egress(rng, now)) + "\n")
            elif kind == "privileged_pod":
                with k8s_path.open("a") as handle:
                    handle.write(json.dumps(inject_privileged_pod(rng, now)) + "\n")
            next_attack_at = time.monotonic() + attack_every_seconds

        time.sleep(interval_seconds)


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
    parser.add_argument(
        "--live",
        action="store_true",
        help="run forever, appending records at a steady rate instead of writing one static batch",
    )
    parser.add_argument("--interval-seconds", type=float, default=2.0)
    parser.add_argument("--attack-every-seconds", type=float, default=45.0)
    args = parser.parse_args()

    rng = random.Random(args.seed)

    if args.live:
        run_live(rng, args.out_dir, args.inject, args.interval_seconds, args.attack_every_seconds)
        return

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
