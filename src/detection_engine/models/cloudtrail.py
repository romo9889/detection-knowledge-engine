"""AWS CloudTrail management-event schema (subset relevant to detections).

Reference shape: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/
cloudtrail-event-reference-record-contents.html

Design note: AWS adds fields to CloudTrail records over time without notice
(new `userIdentity` subtypes, new `additionalEventData` keys, etc.), and
different event sources populate wildly different subsets of the schema. We
therefore validate the fields we *know we need* strictly, and use
``extra="allow"`` so an unrecognized field degrades to "ignored," not
"pipeline crash." Contrast this with ``StrictBaseModel`` in ``common.py``,
used for schemas we own end-to-end.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from detection_engine.models.common import LogSource, NormalizedEvent


class _CloudTrailBase(BaseModel):
    """Shared config: accept AWS's camelCase wire format, tolerate drift."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="allow",
    )


class SessionIssuer(_CloudTrailBase):
    type: str | None = None
    arn: str | None = None
    account_id: str | None = None


class SessionContext(_CloudTrailBase):
    """Present only when userIdentity.type == "AssumedRole".

    This is the single most important nested object for the
    `aws_sts_assume_role_chaining` detection (Milestone 2): the
    `session_issuer.arn` tells us *which role's credentials were used to
    assume the next role*, which is how we reconstruct a chain.
    """

    session_issuer: SessionIssuer | None = None
    creation_date: datetime | None = None
    mfa_authenticated: str | None = None


class UserIdentity(_CloudTrailBase):
    """Sparse by design: an IAMUser identity and an AssumedRole identity
    populate almost entirely disjoint field sets. Every field beyond `type`
    must therefore be optional -- there is no single "complete" identity
    record in CloudTrail.
    """

    type: str
    principal_id: str | None = None
    arn: str | None = None
    account_id: str | None = None
    access_key_id: str | None = None
    session_context: SessionContext | None = None
    invoked_by: str | None = None


class CloudTrailEvent(_CloudTrailBase):
    """A single record from a CloudTrail `Records[]` array."""

    event_version: str
    event_id: str = Field(alias="eventID")
    """AWS spells this "eventID" (capital ID), breaking the otherwise
    consistent camelCase convention -- one of several irregular acronym
    fields (also `sourceIPAddress`) that need an explicit alias override
    rather than relying on the generic `to_camel` generator."""
    event_time: datetime
    event_source: str
    event_name: str
    event_type: str
    aws_region: str | None = None
    source_ip_address: str | None = Field(default=None, alias="sourceIPAddress")
    user_agent: str | None = None
    user_identity: UserIdentity
    request_parameters: dict[str, Any] | None = None
    response_elements: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    management_event: bool | None = None
    recipient_account_id: str | None = None
    additional_event_data: dict[str, Any] = Field(default_factory=dict)
    """Grab-bag of source-specific metadata AWS doesn't formalize per-field.
    Left as a raw dict rather than modeled -- see Milestone 1 discussion on
    schema evolution for why we don't try to type this."""

    def to_normalized(self) -> NormalizedEvent:
        identity = self.user_identity
        actor = identity.arn or identity.principal_id or identity.type
        return NormalizedEvent(
            event_id=self.event_id,
            timestamp=self.event_time,
            source=LogSource.AWS_CLOUDTRAIL,
            actor=actor,
            source_ip=self.source_ip_address,
            action=f"{self.event_source.split('.')[0]}:{self.event_name}",
            resource=self._infer_resource(),
            raw=self.model_dump(mode="json", by_alias=True),
        )

    def _infer_resource(self) -> str | None:
        """Best-effort resource extraction from response/request parameters.

        Deliberately narrow: we only special-case AssumeRole today because
        that's the only resource identity Milestone 2's rules need. This is
        a documented limitation, not an oversight -- see the interviewer
        angle on generalizing extraction vs. YAGNI.
        """
        if self.response_elements and "assumedRoleUser" in self.response_elements:
            return str(self.response_elements["assumedRoleUser"].get("arn"))
        if self.request_parameters and "roleArn" in self.request_parameters:
            return str(self.request_parameters["roleArn"])
        return None
