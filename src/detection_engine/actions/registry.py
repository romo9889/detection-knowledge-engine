"""Remediation actions: a closed, hard-coded allow-list.

Everything about this module is shaped by one requirement -- it must be
impossible for the AI layer, or a crafted API request, to cause an
arbitrary command to run. Three properties deliver that:

1. **Closed registry.** Actions live in a module-level dict built at
   import time. There is no registration hook, no plugin discovery, no
   dynamic import by name. If an action is not written here, it cannot be
   invoked, so the set of things this system can do to your cloud is
   exactly the set a reviewer can read on one screen.

2. **Commands are argument lists, never strings.** Each handler returns a
   `list[str]` (argv), which is passed to `subprocess.run` without a
   shell. Parameters therefore cannot inject additional commands -- a
   parameter containing `; rm -rf /` is one literal argv element, not a
   second command. There is no `shell=True` anywhere in this file.

3. **Parameters are declared and validated.** Each action states which
   parameters it accepts; unknown ones are rejected rather than forwarded.

Dry-run is the default. In this portfolio build, actions render the exact
command they *would* run instead of running it, because the alternative is
a demo that can delete things in a real AWS account. `ACTIONS_DRY_RUN=false`
switches to real execution; that is deliberately opt-in, not opt-out.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from detection_engine.knowledge.phases import IncidentPhase


@dataclass(frozen=True)
class ActionParameter:
    name: str
    description: str
    required: bool = True
    example: str = ""


@dataclass(frozen=True)
class ActionDefinition:
    """One button in the UI. `build_command` turns validated parameters
    into argv; it never runs anything itself, which keeps the dangerous
    part (execution) in exactly one place -- `execute_action` below."""

    name: str
    title: str
    description: str
    phase: IncidentPhase
    build_command: Callable[[dict[str, str]], list[str]]
    parameters: list[ActionParameter] = field(default_factory=list)
    destructive: bool = False
    """Shown in the UI as an extra confirmation. 'Destructive' here means
    hard to undo (deleting a key), not merely impactful (cordoning a node)."""


def _isolate_pod(p: dict[str, str]) -> list[str]:
    return [
        "kubectl", "label", "pod", p["pod"],
        "--namespace", p["namespace"],
        "quarantine=true", "--overwrite",
    ]


def _cordon_node(p: dict[str, str]) -> list[str]:
    return ["kubectl", "cordon", p["node"]]


def _revoke_iam_sessions(p: dict[str, str]) -> list[str]:
    return [
        "aws", "iam", "put-user-policy",
        "--user-name", p["user"],
        "--policy-name", "RevokeOlderSessions",
        "--policy-document", "file://policies/revoke-older-sessions.json",
    ]


def _disable_access_key(p: dict[str, str]) -> list[str]:
    return [
        "aws", "iam", "update-access-key",
        "--access-key-id", p["access_key_id"],
        "--status", "Inactive",
        "--user-name", p["user"],
    ]


def _restore_flow_logs(p: dict[str, str]) -> list[str]:
    return [
        "aws", "ec2", "create-flow-logs",
        "--resource-type", "VPC",
        "--resource-ids", p["vpc_id"],
        "--traffic-type", "ALL",
        "--log-group-name", p.get("log_group", "/aws/vpc/flowlogs"),
    ]


def _revoke_security_group_egress(p: dict[str, str]) -> list[str]:
    return [
        "aws", "ec2", "revoke-security-group-egress",
        "--group-id", p["group_id"],
        "--protocol", "-1",
        "--cidr", "0.0.0.0/0",
    ]


ACTION_REGISTRY: dict[str, ActionDefinition] = {
    action.name: action
    for action in (
        ActionDefinition(
            name="isolate_pod",
            title="Isolate Pod",
            description=(
                "Label the pod `quarantine=true` so the quarantine NetworkPolicy "
                "cuts its traffic. Keeps the container running so its memory and "
                "process state survive for forensics."
            ),
            phase=IncidentPhase.CONTAINMENT,
            build_command=_isolate_pod,
            parameters=[
                ActionParameter("namespace", "Kubernetes namespace", example="payments"),
                ActionParameter("pod", "Pod name", example="evil-pod-7f9c"),
            ],
        ),
        ActionDefinition(
            name="cordon_node",
            title="Cordon Node",
            description="Mark the node unschedulable so no new workload lands on a possibly compromised host.",
            phase=IncidentPhase.CONTAINMENT,
            build_command=_cordon_node,
            parameters=[ActionParameter("node", "Node name", example="ip-10-0-1-23")],
        ),
        ActionDefinition(
            name="revoke_iam_sessions",
            title="Revoke IAM Sessions",
            description=(
                "Attach a deny policy invalidating all sessions issued before now. "
                "Faster than deleting credentials and leaves the audit trail intact."
            ),
            phase=IncidentPhase.CONTAINMENT,
            build_command=_revoke_iam_sessions,
            parameters=[ActionParameter("user", "IAM user name", example="svc-deploy")],
        ),
        ActionDefinition(
            name="disable_access_key",
            title="Disable Access Key",
            description="Set a long-lived IAM access key to Inactive.",
            phase=IncidentPhase.CONTAINMENT,
            build_command=_disable_access_key,
            parameters=[
                ActionParameter("user", "IAM user name", example="svc-deploy"),
                ActionParameter("access_key_id", "Access key ID", example="AKIAEXAMPLE"),
            ],
            destructive=True,
        ),
        ActionDefinition(
            name="restore_flow_logs",
            title="Restore VPC Flow Logs",
            description="Re-enable deleted flow logs so network telemetry resumes immediately.",
            phase=IncidentPhase.CONTAINMENT,
            build_command=_restore_flow_logs,
            parameters=[
                ActionParameter("vpc_id", "VPC ID", example="vpc-0a1b2c3d"),
                ActionParameter("log_group", "CloudWatch log group", required=False,
                                example="/aws/vpc/flowlogs"),
            ],
        ),
        ActionDefinition(
            name="revoke_security_group_egress",
            title="Revoke Open Egress Rule",
            description="Remove the 0.0.0.0/0 outbound rule from the security group.",
            phase=IncidentPhase.CONTAINMENT,
            build_command=_revoke_security_group_egress,
            parameters=[ActionParameter("group_id", "Security group ID", example="sg-0a1b2c3d")],
            destructive=True,
        ),
    )
}


class ActionError(Exception):
    """Raised for unknown actions or invalid parameters."""


@dataclass(frozen=True)
class ActionResult:
    action_name: str
    command: list[str]
    dry_run: bool
    succeeded: bool
    output: str


def dry_run_enabled() -> bool:
    return os.environ.get("ACTIONS_DRY_RUN", "true").lower() not in {"false", "0", "no"}


def validate_parameters(action: ActionDefinition, provided: dict[str, str]) -> dict[str, str]:
    """Reject unknown and missing parameters before building any command.

    Rejecting *unknown* keys matters as much as requiring known ones: it
    means a request cannot smuggle an extra field through to a handler
    that a future edit might start reading.
    """
    allowed = {p.name for p in action.parameters}
    unknown = set(provided) - allowed
    if unknown:
        raise ActionError(f"unknown parameter(s) for {action.name}: {sorted(unknown)}")

    missing = [p.name for p in action.parameters if p.required and not provided.get(p.name)]
    if missing:
        raise ActionError(f"missing required parameter(s) for {action.name}: {missing}")

    cleaned: dict[str, str] = {}
    for key, value in provided.items():
        text = str(value).strip()
        if "\n" in text or "\r" in text:
            raise ActionError(f"parameter {key!r} must not contain newlines")
        cleaned[key] = text
    return cleaned


def execute_action(name: str, parameters: dict[str, str]) -> ActionResult:
    """The single execution point for the whole system.

    Note the lookup: `ACTION_REGISTRY[name]`. A name that is not a key
    raises -- there is no fallback that interprets the string as anything
    else, which is what makes an arbitrary-command request impossible
    rather than merely filtered.
    """
    action = ACTION_REGISTRY.get(name)
    if action is None:
        raise ActionError(f"unknown action: {name!r}")

    cleaned = validate_parameters(action, parameters)
    command = action.build_command(cleaned)

    if dry_run_enabled():
        return ActionResult(
            action_name=name,
            command=command,
            dry_run=True,
            succeeded=True,
            output="DRY RUN - would execute:\n  " + " ".join(command),
        )

    if shutil.which(command[0]) is None:
        return ActionResult(
            action_name=name, command=command, dry_run=False, succeeded=False,
            output=f"{command[0]!r} is not installed on this host",
        )

    try:
        # No shell=True, and `command` is a list: parameters are argv
        # elements and can never become additional commands.
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=60, check=False
        )
    except subprocess.TimeoutExpired:
        return ActionResult(name, command, False, False, "command timed out after 60s")

    output = (completed.stdout + completed.stderr).strip()
    return ActionResult(name, command, False, completed.returncode == 0, output)
