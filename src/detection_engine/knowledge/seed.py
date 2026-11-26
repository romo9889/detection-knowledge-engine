"""Initial knowledge content: one playbook per shipped detection rule.

This is deliberately *content*, not code -- the same philosophy as putting
detections in rules/*.yml instead of in Python. A Knowledge Giver edits
these through the API; this module only supplies the starting set so a
fresh database is useful on first run rather than empty.

Each playbook's `rule_id` matches a rule in rules/, which is what lets the
system answer "this alert fired, what do I do?" with an exact lookup
instead of a search.
"""

from __future__ import annotations

from detection_engine.knowledge.models import Article, Contact, Playbook, PlaybookStep, Role
from detection_engine.knowledge.phases import IncidentPhase
from detection_engine.knowledge.repository import KnowledgeStore

REPORT_TEMPLATE = """## Incident report

**Alert:** {rule_title}
**Detected:** {detected_at}
**Handled by:**
**Severity:**

### What happened
<!-- One paragraph, plain language. What did the attacker/actor do? -->

### How we detected it
Rule `{rule_id}` matched. Evidence:

### What we did
| Phase | Action | By | When |
|---|---|---|---|
| Containment | | | |
| Eradication | | | |
| Recovery | | | |

### Was it a true positive?
<!-- If false positive: what tuning change should the rule get? -->

### Lessons learned (Post-Incident)
<!-- This section is why the report exists. Be specific. -->
"""


def _playbooks() -> list[Playbook]:
    return [
        Playbook(
            id="pb_k8s_privileged_pod",
            rule_id="k8s_privileged_pod_creation",
            title="Privileged Pod / Container Escape Attempt",
            summary=(
                "A Pod was created requesting privileged mode, a hostPath mount, host PID "
                "namespace access, or a cluster-admin binding. Any of these gives the workload "
                "effective node-level control, so treat the node as potentially compromised "
                "until proven otherwise. The highest-value early move is to stop the workload "
                "from doing more, without destroying the evidence of what it already did."
            ),
            phase=IncidentPhase.CONTAINMENT,
            steps=[
                PlaybookStep(
                    order=1,
                    phase=IncidentPhase.DETECTION,
                    instruction=(
                        "Confirm the pod is not a known system workload. CNI plugins, CSI "
                        "drivers and node log collectors in kube-system legitimately need "
                        "privileged mode or hostPath. Check the namespace and service account "
                        "in the alert's matched_event before acting."
                    ),
                ),
                PlaybookStep(
                    order=2,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction=(
                        "Isolate the pod with a deny-all NetworkPolicy rather than deleting it. "
                        "Deleting destroys the running process and its memory, which is the "
                        "evidence; isolating stops lateral movement and keeps it."
                    ),
                    action_name="isolate_pod",
                ),
                PlaybookStep(
                    order=3,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction=(
                        "Cordon the node the pod is scheduled on so nothing else lands on a "
                        "potentially compromised host."
                    ),
                    action_name="cordon_node",
                ),
                PlaybookStep(
                    order=4,
                    phase=IncidentPhase.ERADICATION,
                    instruction=(
                        "Identify how the pod spec was admitted. A privileged pod reaching the "
                        "API server means admission control did not stop it -- find the gap "
                        "(missing Pod Security Standard, over-permissive RBAC on the creating "
                        "service account) and close it."
                    ),
                ),
                PlaybookStep(
                    order=5,
                    phase=IncidentPhase.ERADICATION,
                    instruction=(
                        "Rotate any credentials or service-account tokens that were mounted "
                        "into the pod, and any node-level credentials reachable from the host "
                        "filesystem if a hostPath mount was used."
                    ),
                ),
                PlaybookStep(
                    order=6,
                    phase=IncidentPhase.RECOVERY,
                    instruction=(
                        "Drain and rebuild the node if host access was confirmed. Uncordon "
                        "only after the node is rebuilt, not merely after the pod is gone."
                    ),
                ),
                PlaybookStep(
                    order=7,
                    phase=IncidentPhase.POST_INCIDENT,
                    instruction=(
                        "Write the report. If this was a false positive, add a filter selection "
                        "to the rule for that specific service account -- do not weaken or "
                        "delete the selection block itself."
                    ),
                ),
            ],
            contact_roles=["kubernetes_platform_oncall", "security_incident_lead"],
            report_template=REPORT_TEMPLATE,
            tags=["privilege_escalation", "container_escape", "kubernetes"],
            author="r.obeid",
        ),
        Playbook(
            id="pb_aws_role_chaining",
            rule_id="aws_sts_assume_role_chaining",
            title="AWS STS Role Chaining / Privilege Escalation",
            summary=(
                "One caller identity assumed three or more distinct IAM roles inside five "
                "minutes. This is how an attacker escapes a narrowly-scoped role's permission "
                "boundary, and also how they obscure which identity really performed an "
                "action. The urgent question is not 'which roles' but 'what did the final "
                "role do after it was assumed'."
            ),
            phase=IncidentPhase.CONTAINMENT,
            steps=[
                PlaybookStep(
                    order=1,
                    phase=IncidentPhase.DETECTION,
                    instruction=(
                        "Check whether the actor is CI/CD or an SSO broker. Pipeline runners "
                        "legitimately chain roles and are the single most common false "
                        "positive for this rule. The actor ARN is in the alert."
                    ),
                ),
                PlaybookStep(
                    order=2,
                    phase=IncidentPhase.DETECTION,
                    instruction=(
                        "Pull every CloudTrail event for the chained session, not just the "
                        "AssumeRole calls. The escalation is the setup; the damage is whatever "
                        "the last assumed role did."
                    ),
                ),
                PlaybookStep(
                    order=3,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction=(
                        "Revoke the originating identity's active sessions by attaching an "
                        "AWSRevokeOlderSessions-style deny policy. Revoking sessions is "
                        "faster than deleting keys and does not break the audit trail."
                    ),
                    action_name="revoke_iam_sessions",
                ),
                PlaybookStep(
                    order=4,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction="Disable the originating access key if it is a long-lived IAM user key.",
                    action_name="disable_access_key",
                ),
                PlaybookStep(
                    order=5,
                    phase=IncidentPhase.ERADICATION,
                    instruction=(
                        "Audit the trust policies that permitted the chain. Each hop was "
                        "allowed by some role's AssumeRolePolicyDocument -- that chain of "
                        "trust is the vulnerability, not the individual call."
                    ),
                ),
                PlaybookStep(
                    order=6,
                    phase=IncidentPhase.RECOVERY,
                    instruction=(
                        "Reissue credentials to the legitimate owner and confirm normal "
                        "operations resume without the removed trust relationships."
                    ),
                ),
                PlaybookStep(
                    order=7,
                    phase=IncidentPhase.POST_INCIDENT,
                    instruction=(
                        "If CI/CD caused this, add a `filter_ci_deploy` selection to the rule "
                        "scoped to that exact assumed-role prefix, and record the ARN here so "
                        "the next on-call does not re-investigate it."
                    ),
                ),
            ],
            contact_roles=["aws_cloud_oncall", "security_incident_lead"],
            report_template=REPORT_TEMPLATE,
            tags=["privilege_escalation", "lateral_movement", "aws", "iam"],
            author="r.obeid",
        ),
        Playbook(
            id="pb_egress_tampering",
            rule_id="anomalous_outbound_egress",
            title="Unrestricted Egress or Flow-Log Tampering",
            summary=(
                "Either a security group now allows unrestricted (0.0.0.0/0) outbound traffic, "
                "or VPC Flow Logs were deleted. Both are exfiltration precursors, and the "
                "flow-log deletion is the more serious of the two: it removes the telemetry "
                "that would show the exfiltration itself. Treat log deletion as hostile until "
                "a change ticket proves otherwise."
            ),
            phase=IncidentPhase.CONTAINMENT,
            steps=[
                PlaybookStep(
                    order=1,
                    phase=IncidentPhase.DETECTION,
                    instruction=(
                        "Determine which of the two triggered: open egress rule, or flow-log "
                        "deletion. Check the alert's action field."
                    ),
                ),
                PlaybookStep(
                    order=2,
                    phase=IncidentPhase.DETECTION,
                    instruction=(
                        "Correlate with a change ticket. Planned flow-log migration is a "
                        "documented false positive; unplanned deletion is not."
                    ),
                ),
                PlaybookStep(
                    order=3,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction=(
                        "If flow logs were deleted, re-enable them first. You cannot "
                        "investigate exfiltration with the telemetry switched off, and every "
                        "minute without it is permanently lost visibility."
                    ),
                    action_name="restore_flow_logs",
                ),
                PlaybookStep(
                    order=4,
                    phase=IncidentPhase.CONTAINMENT,
                    instruction="Revoke the unrestricted egress rule from the security group.",
                    action_name="revoke_security_group_egress",
                ),
                PlaybookStep(
                    order=5,
                    phase=IncidentPhase.ERADICATION,
                    instruction=(
                        "Identify the identity that made the change and treat it as the "
                        "primary lead. Network-boundary tampering is rarely the first thing "
                        "an attacker does -- look backwards for the initial access."
                    ),
                ),
                PlaybookStep(
                    order=6,
                    phase=IncidentPhase.RECOVERY,
                    instruction=(
                        "Review flow-log data from before the deletion for outbound transfers "
                        "to unfamiliar destinations, and confirm restored rules match the "
                        "documented baseline."
                    ),
                ),
                PlaybookStep(
                    order=7,
                    phase=IncidentPhase.POST_INCIDENT,
                    instruction=(
                        "Record whether this was change-ticket-correlated. Repeated benign "
                        "hits in non-production accounts are the signal to scope this rule by "
                        "account tag rather than to lower its severity globally."
                    ),
                ),
            ],
            contact_roles=["aws_cloud_oncall", "network_security"],
            report_template=REPORT_TEMPLATE,
            tags=["defense_evasion", "exfiltration", "aws", "network"],
            author="r.obeid",
        ),
    ]


def _contacts() -> list[Contact]:
    return [
        Contact(
            id="ct_sec_lead",
            role_name="security_incident_lead",
            display_name="Security Incident Lead (on-call rota)",
            channel="#sec-incident / +49 000 0000001",
            escalation_order=1,
            threat_tags=[],  # catch-all: always notified
        ),
        Contact(
            id="ct_k8s_oncall",
            role_name="kubernetes_platform_oncall",
            display_name="Kubernetes Platform On-Call",
            channel="#platform-oncall",
            escalation_order=2,
            threat_tags=["container_escape", "kubernetes", "privilege_escalation"],
        ),
        Contact(
            id="ct_aws_oncall",
            role_name="aws_cloud_oncall",
            display_name="AWS Cloud On-Call",
            channel="#cloud-oncall",
            escalation_order=2,
            threat_tags=["aws", "iam", "lateral_movement"],
        ),
        Contact(
            id="ct_netsec",
            role_name="network_security",
            display_name="Network Security",
            channel="#netsec",
            escalation_order=3,
            threat_tags=["network", "exfiltration", "defense_evasion"],
        ),
    ]


def _articles() -> list[Article]:
    """Starter wiki entries, written as a Knowledge Giver would write them."""
    return [
        Article(
            id="art_how_triage_works",
            title="How to triage an alert in this system",
            body=(
                "Every alert you see was produced by a deterministic rule match, not by a "
                "model. That means the question is never 'is the detection real?' but 'is "
                "this activity authorized?'.\n\n"
                "1. Read the alert's matched_event. It contains the actual log record.\n"
                "2. Open the linked playbook. It is linked by rule_id, so it is always the "
                "right one.\n"
                "3. Read the AI summary if present. It is a reading aid, not evidence -- it "
                "can only repeat what is in the playbook and past incidents, and it cites "
                "which documents it used. Check those citations before you rely on it.\n"
                "4. Work the containment steps. Buttons execute predefined scripts; there is "
                "no step the system takes on its own.\n"
                "5. Write the report. If you skip this, the next person starts from zero."
            ),
            phase=IncidentPhase.PREPARATION,
            tags=["process", "triage", "onboarding"],
            author="r.obeid",
            author_role=Role.KNOWLEDGE_GIVER,
        ),
        Article(
            id="art_false_positive_policy",
            title="Tuning policy: never delete a selection block",
            body=(
                "When a rule produces a false positive, the fix is to add a filter selection "
                "that excludes the specific known-benign actor, and reference it in the "
                "condition with 'and not'. The condition grammar supports this directly.\n\n"
                "Do not: lower the severity, delete the selection block, or widen the "
                "correlation threshold. Those weaken the detection for every actor in order "
                "to silence one, and the weakening is invisible later -- nobody reading the "
                "rule six months from now will know it was tuned down for one CI pipeline.\n\n"
                "Record the tuning in the incident report so the reasoning survives."
            ),
            phase=IncidentPhase.POST_INCIDENT,
            tags=["tuning", "false_positive", "process"],
            author="r.obeid",
            author_role=Role.KNOWLEDGE_GIVER,
        ),
        Article(
            id="art_ai_boundary",
            title="What the AI assistant is and is not allowed to do",
            body=(
                "The assistant reads two things: the alert that already fired, and documents "
                "retrieved from this knowledge base. It writes one thing: a paragraph on your "
                "screen.\n\n"
                "It cannot decide whether an event is malicious -- that decision was already "
                "made by the rule engine before the assistant was called. It cannot create or "
                "edit detection rules. It cannot run any remediation script; the action "
                "endpoints require a human operator identity and are not reachable from the "
                "assistant's code path at all.\n\n"
                "The worst thing a hallucination can do here is mislead you in a paragraph you "
                "are expected to check against the cited playbook. That is the entire point of "
                "keeping it outside the execution path."
            ),
            phase=IncidentPhase.PREPARATION,
            tags=["ai", "process", "security"],
            author="r.obeid",
            author_role=Role.KNOWLEDGE_GIVER,
        ),
    ]


def seed_knowledge_base(store: KnowledgeStore, *, overwrite: bool = False) -> dict[str, int]:
    """Populate a knowledge base with the starting content.

    Idempotent by default: existing records are left alone, so restarting
    the API never clobbers a Knowledge Giver's edits. Pass `overwrite=True`
    only to reset to shipped defaults.
    """
    counts = {"playbooks": 0, "contacts": 0, "articles": 0}

    for playbook in _playbooks():
        if overwrite or store.playbooks.get(playbook.id) is None:
            store.playbooks.upsert(playbook)
            counts["playbooks"] += 1

    existing_contacts = {c.id for c in store.contacts.list()}
    for contact in _contacts():
        if overwrite or contact.id not in existing_contacts:
            store.contacts.upsert(contact)
            counts["contacts"] += 1

    for article in _articles():
        if overwrite or store.articles.get(article.id) is None:
            store.articles.upsert(article)
            counts["articles"] += 1

    return counts
