"""Source-agnostic primitives shared by every log schema and the rule engine.

The rule engine and correlation state (Milestones 2-3) are written entirely
against ``NormalizedEvent``. They never import ``CloudTrailEvent`` or
``K8sAuditEvent`` directly -- that is what lets a single detection rule
"anonymous_outbound_egress.yml" match against both AWS VPC flow-adjacent
CloudTrail actions and Kubernetes egress-adjacent audit events without the
rule author (or the matcher) knowing which log source produced the event.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict


class LogSource(StrEnum):
    """Discriminator for which raw schema an event originated from.

    A plain string field would work too, but an enum gives us exhaustiveness
    checking in the ingestion dispatcher (mypy flags a missing `match` arm)
    and rejects typos in rule YAML ("k8s-audit" vs "k8s_audit") at load time
    instead of at match time.
    """

    AWS_CLOUDTRAIL = "aws_cloudtrail"
    K8S_AUDIT = "k8s_audit"


class Severity(StrEnum):
    """Alert severity, ordered low to high for threshold comparisons."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class StrictBaseModel(BaseModel):
    """Base for models we author ourselves (rules, alerts, normalized events).

    Unlike the raw log schemas (which must tolerate whatever the cloud
    provider sends), anything *we* define should reject unexpected fields --
    an unknown field here means a bug in our own code, not upstream drift,
    and we want that to fail loudly in tests rather than pass silently.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class NormalizedEvent(StrictBaseModel):
    """Source-agnostic projection of a single audit event.

    This is deliberately small. It is *not* a replacement for the raw typed
    event -- it is the subset of fields every detection rule can rely on
    regardless of source, plus a `raw` escape hatch back to the fully typed
    original for rules that need source-specific fields (e.g. a K8s rule
    inspecting `hostPath` volume mounts).
    """

    event_id: str
    timestamp: datetime
    source: LogSource
    actor: str
    """Best-effort identity string: IAM ARN for AWS, username for K8s."""
    source_ip: str | None
    action: str
    """Normalized verb, e.g. "sts:AssumeRole" or "k8s:pods:create"."""
    resource: str | None
    """Best-effort target resource identifier, if one exists."""
    raw: dict[str, Any]
    """The original event, as `model_dump(mode="json")`, for rules/forensics
    that need fields outside this normalized subset."""
