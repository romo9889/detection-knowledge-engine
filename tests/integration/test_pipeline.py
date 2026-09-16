import asyncio
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from generate_synthetic_logs import generate

from detection_engine.ingestion.pipeline import run_pipeline
from detection_engine.ingestion.readers import iter_ndjson
from detection_engine.models.common import LogSource
from detection_engine.rules.loader import load_rules
from detection_engine.rules.matcher import RuleEngine
from tests.conftest import assume_role_record, k8s_pod_record

T0 = datetime(2026, 9, 17, 9, 0, 0, tzinfo=UTC)


def test_high_volume_batch_produces_exactly_the_expected_true_positives(
    rules_dir: Path, tmp_path: Path
) -> None:
    """5,000 events of realistic benign background traffic plus one
    injected attack scenario per rule type -- the engine must scale
    through the volume without error and fire on exactly the injected
    scenarios, with zero false positives from the benign noise."""
    rng = random.Random(1234)
    aws_records, k8s_records = generate(
        rng, benign_aws_count=2500, benign_k8s_count=2500, inject="all", start=T0
    )

    aws_path = tmp_path / "cloudtrail.ndjson"
    k8s_path = tmp_path / "k8s_audit.ndjson"
    aws_path.write_text("\n".join(json.dumps(r) for r in aws_records))
    k8s_path.write_text("\n".join(json.dumps(r) for r in k8s_records))

    rules, errors = load_rules(rules_dir)
    assert errors == []
    engine = RuleEngine(rules)

    alerts = []
    for event in iter_ndjson(aws_path, LogSource.AWS_CLOUDTRAIL):
        alerts.extend(engine.evaluate(event))
    for event in iter_ndjson(k8s_path, LogSource.K8S_AUDIT):
        alerts.extend(engine.evaluate(event))

    rule_hit_counts: dict[str, int] = {}
    for alert in alerts:
        rule_hit_counts[alert.rule_id] = rule_hit_counts.get(alert.rule_id, 0) + 1

    assert rule_hit_counts == {
        "aws_sts_assume_role_chaining": 1,
        "k8s_privileged_pod_creation": 1,
        "anomalous_outbound_egress": 1,
    }


def test_concurrent_multi_source_pipeline_end_to_end(rules_dir: Path, tmp_path: Path) -> None:
    """Exercises the full async stack together: two files tailed
    concurrently, fanned into one event stream, matched by the engine,
    delivered to a sink -- including the stateful correlation rule, which
    only fires once events accumulate across multiple reads of the same
    (live-growing) file."""

    async def scenario() -> list[str]:
        aws_path = tmp_path / "aws.ndjson"
        k8s_path = tmp_path / "k8s.ndjson"
        aws_path.write_text("")
        k8s_path.write_text(json.dumps(k8s_pod_record(
            T0, request_object={"spec": {"containers": [{"securityContext": {"privileged": True}}]}}
        )) + "\n")

        rules, errors = load_rules(rules_dir)
        assert errors == []
        engine = RuleEngine(rules)

        seen_rule_ids: list[str] = []

        def sink(alert: object) -> None:
            seen_rule_ids.append(alert.rule_id)  # type: ignore[attr-defined]

        task = asyncio.create_task(
            run_pipeline(
                {LogSource.AWS_CLOUDTRAIL: aws_path, LogSource.K8S_AUDIT: k8s_path},
                engine,
                sink,
                poll_interval=0.05,
            )
        )

        actor = "arn:aws:sts::123456789012:assumed-role/Dev/jdoe"
        for i, role in enumerate(["RoleA", "RoleB", "RoleC"]):
            await asyncio.sleep(0.05)
            with aws_path.open("a") as handle:
                handle.write(
                    json.dumps(
                        assume_role_record(
                            actor,
                            f"arn:aws:iam::123456789012:role/{role}",
                            T0 + timedelta(seconds=i * 10),
                        )
                    )
                    + "\n"
                )

        await asyncio.sleep(0.5)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return seen_rule_ids

    rule_ids = asyncio.run(scenario())
    assert "k8s_privileged_pod_creation" in rule_ids
    assert "aws_sts_assume_role_chaining" in rule_ids
