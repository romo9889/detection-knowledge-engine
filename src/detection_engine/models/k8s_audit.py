"""Kubernetes audit event schema (audit.k8s.io/v1).

Reference: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/

Unlike CloudTrail, the K8s audit *envelope* (user, verb, objectRef, stage)
is small and stable. The volatility lives entirely inside `requestObject` /
`responseObject`, which is a full, arbitrary Kubernetes API object (a Pod
spec, a ClusterRoleBinding, a ConfigMap, ...). Modeling every possible
object type here would mean re-implementing the Kubernetes API's object
model -- out of scope and a maintenance trap. Instead we keep those two
fields as untyped dicts and let individual detection rules (Milestone 2)
reach into the specific paths they care about (e.g.
`requestObject.spec.containers[].securityContext.privileged`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from detection_engine.models.common import LogSource, NormalizedEvent


class K8sUser(BaseModel):
    model_config = ConfigDict(extra="allow")

    username: str
    uid: str | None = None
    groups: list[str] = Field(default_factory=list)


class ObjectRef(BaseModel):
    model_config = ConfigDict(extra="allow")

    resource: str | None = None
    namespace: str | None = None
    name: str | None = None
    api_group: str | None = Field(default=None, alias="apiGroup")
    api_version: str | None = Field(default=None, alias="apiVersion")
    subresource: str | None = None


class ResponseStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    code: int | None = None
    reason: str | None = None


class K8sAuditEvent(BaseModel):
    """A single event from the API server's audit log stream."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    kind: str
    api_version: str = Field(alias="apiVersion")
    audit_id: str = Field(alias="auditID")
    stage: str
    request_uri: str = Field(alias="requestURI")
    verb: str
    user: K8sUser
    source_ips: list[str] = Field(default_factory=list, alias="sourceIPs")
    user_agent: str | None = Field(default=None, alias="userAgent")
    object_ref: ObjectRef | None = Field(default=None, alias="objectRef")
    response_status: ResponseStatus | None = Field(default=None, alias="responseStatus")
    request_object: dict[str, Any] | None = Field(default=None, alias="requestObject")
    response_object: dict[str, Any] | None = Field(default=None, alias="responseObject")
    request_received_timestamp: datetime = Field(alias="requestReceivedTimestamp")
    stage_timestamp: datetime = Field(alias="stageTimestamp")
    annotations: dict[str, Any] = Field(default_factory=dict)

    def to_normalized(self) -> NormalizedEvent:
        ref = self.object_ref
        resource = None
        if ref is not None:
            parts = [p for p in (ref.namespace, ref.resource, ref.name) if p]
            resource = "/".join(parts) or None
        return NormalizedEvent(
            event_id=self.audit_id,
            timestamp=self.stage_timestamp,
            source=LogSource.K8S_AUDIT,
            actor=self.user.username,
            source_ip=self.source_ips[0] if self.source_ips else None,
            action=f"k8s:{ref.resource}:{self.verb}" if ref else f"k8s:{self.verb}",
            resource=resource,
            raw=self.model_dump(mode="json", by_alias=True),
        )
