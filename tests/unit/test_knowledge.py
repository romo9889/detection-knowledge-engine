"""Knowledge layer: phases, repositories, retrieval, seeding."""

from __future__ import annotations

from detection_engine.knowledge.models import (
    AlertStatus,
    Article,
    Incident,
    Role,
)
from detection_engine.knowledge.phases import PHASES, IncidentPhase, default_phase_for_alert


def test_phases_are_ordered_and_complete() -> None:
    assert [p.id for p in PHASES] == [
        IncidentPhase.PREPARATION,
        IncidentPhase.DETECTION,
        IncidentPhase.CONTAINMENT,
        IncidentPhase.ERADICATION,
        IncidentPhase.RECOVERY,
        IncidentPhase.POST_INCIDENT,
    ]
    assert [p.order_index for p in PHASES] == [1, 2, 3, 4, 5, 6]
    # The paper names them in German; both labels must survive.
    assert {p.name_de for p in PHASES} >= {"Erkennung", "Eindämmung", "Beseitigung"}


def test_new_alerts_start_in_detection() -> None:
    """The engine detects; it does not contain. Anything else would mean
    the system claims a containment it never performed."""
    assert default_phase_for_alert() is IncidentPhase.DETECTION


def test_alert_round_trips_through_storage(knowledge_store, sample_alert) -> None:
    stored = knowledge_store.alerts.save(sample_alert)
    loaded = knowledge_store.alerts.get(stored.alert_id)

    assert loaded is not None
    assert loaded.rule_id == sample_alert.rule_id
    assert loaded.severity == sample_alert.severity
    assert loaded.mitre_techniques == ["T1610", "T1611"]
    assert loaded.matched_event["actor"] == "system:serviceaccount:default:compromised-sa"
    assert loaded.status is AlertStatus.NEW
    assert loaded.phase is IncidentPhase.DETECTION


def test_saving_the_same_alert_twice_does_not_duplicate(knowledge_store, sample_alert) -> None:
    knowledge_store.alerts.save(sample_alert)
    knowledge_store.alerts.save(sample_alert)
    assert len(knowledge_store.alerts.list()) == 1


def test_triage_updates_only_status_and_phase(knowledge_store, sample_alert) -> None:
    """The machine's verdict must stay immutable while humans work on it."""
    stored = knowledge_store.alerts.save(sample_alert)
    updated = knowledge_store.alerts.update_triage(
        stored.alert_id, status=AlertStatus.RESOLVED, phase=IncidentPhase.RECOVERY
    )
    assert updated is not None
    assert updated.status is AlertStatus.RESOLVED
    assert updated.phase is IncidentPhase.RECOVERY
    assert updated.rule_id == stored.rule_id
    assert updated.severity == stored.severity
    assert updated.matched_event == stored.matched_event


def test_triage_on_missing_alert_returns_none(knowledge_store) -> None:
    assert knowledge_store.alerts.update_triage("nope", status=AlertStatus.RESOLVED) is None


def test_playbook_lookup_by_rule_id_is_exact(seeded_store) -> None:
    """The primary retrieval path involves no ranking -- an alert's rule_id
    joins directly to its playbook."""
    playbook = seeded_store.playbooks.for_rule("k8s_privileged_pod_creation")
    assert playbook is not None
    assert playbook.id == "pb_k8s_privileged_pod"
    assert seeded_store.playbooks.for_rule("no_such_rule") is None


def test_every_shipped_rule_has_a_playbook(seeded_store, rules_dir) -> None:
    """A detection with no documented response leaves the on-call engineer
    with an alert and no next step -- which is the gap this whole layer
    exists to close."""
    from detection_engine.rules.loader import load_rules

    rules, errors = load_rules(rules_dir)
    assert not errors
    missing = [r.id for r in rules if seeded_store.playbooks.for_rule(r.id) is None]
    assert not missing, f"rules without a playbook: {missing}"


def test_playbook_action_names_all_exist_in_the_registry(seeded_store) -> None:
    """A playbook step that names a nonexistent action renders a button
    that always fails. Catch it here, not during an incident."""
    from detection_engine.actions.registry import ACTION_REGISTRY

    for playbook in seeded_store.playbooks.list():
        for step in playbook.steps:
            if step.action_name:
                assert step.action_name in ACTION_REGISTRY, (
                    f"{playbook.id} step {step.order} references unknown action "
                    f"{step.action_name!r}"
                )


def test_contact_matrix_routes_by_tag_and_always_has_a_catch_all(seeded_store) -> None:
    k8s = seeded_store.contacts.for_tags(["container_escape"])
    assert any(c.role_name == "kubernetes_platform_oncall" for c in k8s)

    # Even an unrecognized tag must reach someone: failing open on
    # notification is the safe direction.
    unknown = seeded_store.contacts.for_tags(["something_nobody_tagged"])
    assert unknown, "an unmatched alert must still route to the catch-all contact"
    assert unknown[0].escalation_order == 1


def test_contacts_are_returned_in_escalation_order(seeded_store) -> None:
    contacts = seeded_store.contacts.for_tags(["aws", "iam"])
    orders = [c.escalation_order for c in contacts]
    assert orders == sorted(orders)


def test_full_text_search_finds_playbooks_and_articles(seeded_store) -> None:
    hits = seeded_store.search("privileged pod isolate network policy")
    assert hits
    assert any(h["doc_type"] == "playbook" for h in hits)


def test_search_tolerates_fts_operator_characters(seeded_store) -> None:
    """Query text is sanitized into literal terms, so FTS5 syntax in a
    search box cannot raise or change which columns are searched."""
    for hostile in ['pod" OR "', "NEAR(a b)", "col:value", "*", "AND OR NOT", ""]:
        assert isinstance(seeded_store.search(hostile), list)


def test_search_returns_nothing_for_terms_that_are_too_short(seeded_store) -> None:
    assert seeded_store.search("a b") == []


def test_incident_write_up_becomes_retrievable(knowledge_store) -> None:
    """The learning loop: saving a report indexes it, so the next alert
    from the same rule retrieves it as precedent."""
    knowledge_store.incidents.upsert(
        Incident(
            id="inc_1",
            alert_id="a1",
            rule_id="k8s_privileged_pod_creation",
            title="Builder service account created a privileged pod",
            phase=IncidentPhase.POST_INCIDENT,
            status=AlertStatus.RESOLVED,
            notes="Turned out to be a misconfigured Helm chart, not an attacker.",
        )
    )
    hits = knowledge_store.search("misconfigured Helm chart privileged")
    assert any(h["doc_id"] == "inc_1" for h in hits)

    history = knowledge_store.incidents.for_rule("k8s_privileged_pod_creation")
    assert [i.id for i in history] == ["inc_1"]


def test_incident_history_excludes_the_current_alert(knowledge_store) -> None:
    """An alert must not be shown as precedent for itself."""
    knowledge_store.incidents.upsert(
        Incident(id="inc_self", alert_id="a1", rule_id="r1", title="t",
                 phase=IncidentPhase.DETECTION)
    )
    assert knowledge_store.incidents.for_rule("r1", exclude_alert="a1") == []
    assert len(knowledge_store.incidents.for_rule("r1")) == 1


def test_seeding_is_idempotent(knowledge_store) -> None:
    """Restarting the API must never clobber a Knowledge Giver's edits."""
    from detection_engine.knowledge.seed import seed_knowledge_base

    first = seed_knowledge_base(knowledge_store)
    assert first["playbooks"] == 3

    edited = knowledge_store.playbooks.get("pb_k8s_privileged_pod")
    assert edited is not None
    knowledge_store.playbooks.upsert(edited.model_copy(update={"summary": "EDITED BY A HUMAN"}))

    second = seed_knowledge_base(knowledge_store)
    assert second == {"playbooks": 0, "contacts": 0, "articles": 0}
    survived = knowledge_store.playbooks.get("pb_k8s_privileged_pod")
    assert survived is not None and survived.summary == "EDITED BY A HUMAN"


def test_overwrite_seeding_restores_defaults(knowledge_store) -> None:
    from detection_engine.knowledge.seed import seed_knowledge_base

    seed_knowledge_base(knowledge_store)
    edited = knowledge_store.playbooks.get("pb_k8s_privileged_pod")
    knowledge_store.playbooks.upsert(edited.model_copy(update={"summary": "x"}))
    seed_knowledge_base(knowledge_store, overwrite=True)
    assert knowledge_store.playbooks.get("pb_k8s_privileged_pod").summary != "x"


def test_deleting_a_playbook_removes_it_from_the_search_index(seeded_store) -> None:
    """A stale index entry would let the AI retrieve a playbook a Giver
    deliberately removed."""
    assert seeded_store.playbooks.delete("pb_k8s_privileged_pod")
    hits = seeded_store.search("privileged pod isolate network policy")
    assert not any(h["doc_id"] == "pb_k8s_privileged_pod" for h in hits)


def test_articles_record_their_author_role(knowledge_store) -> None:
    saved = knowledge_store.articles.upsert(
        Article(id="a1", title="What I learned", body="Notes from my first on-call.",
                author="junior", author_role=Role.KNOWLEDGE_WINNER)
    )
    loaded = knowledge_store.articles.get(saved.id)
    assert loaded is not None and loaded.author_role is Role.KNOWLEDGE_WINNER


def test_corrupt_json_column_degrades_instead_of_raising(knowledge_store, sample_alert) -> None:
    """One unreadable row must not break the whole alert listing."""
    stored = knowledge_store.alerts.save(sample_alert)
    with knowledge_store.db.write() as conn:
        conn.execute("UPDATE alerts SET tags = ? WHERE alert_id = ?", ("{not json", stored.alert_id))

    loaded = knowledge_store.alerts.get(stored.alert_id)
    assert loaded is not None
    assert loaded.tags == []
    assert loaded.rule_id == sample_alert.rule_id


def test_action_log_is_append_only(knowledge_store) -> None:
    from detection_engine.knowledge.repository import ActionLogRepository

    assert not hasattr(knowledge_store.action_log, "delete")
    assert not hasattr(knowledge_store.action_log, "update")

    from detection_engine.knowledge.models import ActionLogEntry

    knowledge_store.action_log.record(
        ActionLogEntry(id=ActionLogRepository.new_id(), action_name="isolate_pod",
                       alert_id="a1", executed_by="rosa", executed_by_role=Role.KNOWLEDGE_GIVER)
    )
    entries = knowledge_store.action_log.list(alert_id="a1")
    assert len(entries) == 1 and entries[0].executed_by == "rosa"


def test_playbook_steps_cover_the_response_phases(seeded_store) -> None:
    """Each shipped playbook should carry the incident through, not stop
    at containment -- the post-incident step is what feeds the loop."""
    for playbook in seeded_store.playbooks.list():
        phases = {s.phase for s in playbook.steps}
        assert IncidentPhase.CONTAINMENT in phases, playbook.id
        assert IncidentPhase.POST_INCIDENT in phases, playbook.id


def test_alert_counts_group_correctly(knowledge_store, sample_alert) -> None:
    knowledge_store.alerts.save(sample_alert)
    assert knowledge_store.alerts.count_by_severity() == {"high": 1}
    assert knowledge_store.alerts.count_by_status() == {"new": 1}
    assert knowledge_store.alerts.count_by_phase() == {"detection": 1}
