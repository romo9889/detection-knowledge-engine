"""Alert output schema: what the engine emits when a rule fires.

This is intentionally decoupled from both raw log schemas -- an alert
references a `NormalizedEvent`, never a `CloudTrailEvent` or
`K8sAuditEvent` directly, so alert sinks (Milestone 3/5: stdout, file,
webhook) never need to know which log source triggered them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import Field

from detection_engine.models.common import NormalizedEvent, Severity, StrictBaseModel


class Alert(StrictBaseModel):
    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str
    """Stable slug from the rule YAML, e.g. "aws_sts_assume_role_chaining"."""
    rule_title: str
    severity: Severity
    mitre_techniques: list[str] = Field(default_factory=list)
    """ATT&CK technique IDs, e.g. ["T1548.005", "T1078.004"]."""
    description: str
    matched_event: NormalizedEvent
    """The event that caused the match. For correlation rules (Milestone 3)
    this is the *triggering* event; earlier events in the window are
    referenced by ID in `context`, not embedded, to keep alerts small."""
    context: dict[str, Any] = Field(default_factory=dict)
    """Rule-specific evidence, e.g. {"assumed_role_count": 4,
    "window_seconds": 300, "related_event_ids": [...]}. Free-form by design
    -- forcing a fixed schema here would mean every new correlation rule
    needs a schema migration."""
    tags: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
