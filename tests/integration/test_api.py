"""End-to-end API tests: the control plane, RBAC, and the full triage flow.

Runs against the real FastAPI app with an in-memory database and the
no-model summariser -- no server, no network, no Ollama.
"""

from __future__ import annotations

import pytest

# --------------------------------------------------------------------------
# meta
# --------------------------------------------------------------------------

def test_health_reports_the_loaded_configuration(api_client) -> None:
    body = api_client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["rules_loaded"] == 3
    assert body["rule_load_errors"] == 0
    assert body["actions_dry_run"] is True


def test_architecture_endpoint_states_the_invariants(api_client) -> None:
    """Served as data so the UI renders the guarantees from the backend's
    own description rather than restating them in HTML."""
    body = api_client.get("/api/architecture").json()
    decides = [layer["id"] for layer in body["layers"] if layer["decides"]]
    assert decides == ["detection"]
    assert any("deterministic" in inv for inv in body["invariants"])


def test_the_frontend_is_served(api_client) -> None:
    assert api_client.get("/").status_code == 200
    assert api_client.get("/static/app.js").status_code == 200


# --------------------------------------------------------------------------
# detection -> alerts
# --------------------------------------------------------------------------

def test_scanning_sample_logs_produces_exactly_the_expected_alerts(api_client) -> None:
    """The same engine that runs in streaming mode, replayed over a batch:
    405 events in, one true positive per rule out, no false positives."""
    result = api_client.post("/api/rules/scan", json={"limit": 20000}).json()
    assert result["events_scanned"] > 400
    assert result["alerts_created"] == 3

    alerts = api_client.get("/api/alerts").json()
    assert {a["rule_id"] for a in alerts} == {
        "k8s_privileged_pod_creation",
        "aws_sts_assume_role_chaining",
        "anomalous_outbound_egress",
    }


def test_alerts_can_be_filtered(api_client) -> None:
    api_client.post("/api/rules/scan", json={"limit": 20000})
    high = api_client.get("/api/alerts", params={"severity": "high"}).json()
    assert high and all(a["severity"] == "high" for a in high)

    new = api_client.get("/api/alerts", params={"status": "new"}).json()
    assert len(new) == 3


def test_alert_stats_summarize_the_queue(api_client) -> None:
    api_client.post("/api/rules/scan", json={"limit": 20000})
    stats = api_client.get("/api/alerts/stats").json()
    assert stats["total"] == 3
    assert stats["by_phase"] == {"detection": 3}


def test_missing_alert_returns_404(api_client) -> None:
    assert api_client.get("/api/alerts/does-not-exist").status_code == 404


# --------------------------------------------------------------------------
# knowledge layer
# --------------------------------------------------------------------------

def test_phases_are_served_from_the_backend(api_client) -> None:
    phases = api_client.get("/api/knowledge/phases").json()
    assert [p["id"] for p in phases][:3] == ["preparation", "detection", "containment"]
    assert phases[1]["name_de"] == "Erkennung"


def test_alert_context_joins_playbook_contacts_and_history(api_client) -> None:
    """The deterministic knowledge lookup -- no model involved. An analyst
    who distrusts the AI entirely loses only the prose."""
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert = next(a for a in api_client.get("/api/alerts").json()
                 if a["rule_id"] == "k8s_privileged_pod_creation")

    context = api_client.get(f"/api/alerts/{alert['alert_id']}/context").json()
    assert context["playbook"]["id"] == "pb_k8s_privileged_pod"
    assert context["contacts"]
    assert len(context["phases"]) == 6


def test_knowledge_search_is_the_same_index_the_ai_uses(api_client) -> None:
    results = api_client.get("/api/knowledge/search", params={"q": "privileged pod"}).json()
    assert results["results"]


def test_search_rejects_a_too_short_query(api_client) -> None:
    assert api_client.get("/api/knowledge/search", params={"q": "a"}).status_code == 422


# --------------------------------------------------------------------------
# role-based access control
# --------------------------------------------------------------------------

def test_requests_default_to_the_lower_privileged_role(api_client) -> None:
    """A forgotten header must not grant authoring rights."""
    response = api_client.post("/api/rules", json={"filename": "x.yml", "content": "id: x"})
    assert response.status_code == 403
    assert "knowledge_giver" in response.json()["detail"]


def test_a_winner_cannot_write_canon(api_client, winner_headers) -> None:
    playbook = api_client.get("/api/knowledge/playbooks").json()[0]
    response = api_client.put(
        f"/api/knowledge/playbooks/{playbook['id']}", json=playbook, headers=winner_headers
    )
    assert response.status_code == 403


def test_a_giver_can_write_canon(api_client, giver_headers) -> None:
    playbook = api_client.get("/api/knowledge/playbooks").json()[0]
    playbook["summary"] = "Revised by a senior engineer."
    response = api_client.put(
        f"/api/knowledge/playbooks/{playbook['id']}", json=playbook, headers=giver_headers
    )
    assert response.status_code == 200
    assert response.json()["summary"] == "Revised by a senior engineer."


def test_a_winner_can_contribute_an_article(api_client, winner_headers) -> None:
    """The knowledge-transfer return path: juniors write up what they
    learned, and it becomes retrievable for the next person."""
    response = api_client.post(
        "/api/knowledge/articles",
        json={"title": "What I learned on my first on-call", "body": "Check the namespace first.",
              "tags": ["triage"]},
        headers=winner_headers,
    )
    assert response.status_code == 200
    article = response.json()
    assert article["author"] == "junior"
    assert article["author_role"] == "knowledge_winner"

    hits = api_client.get("/api/knowledge/search", params={"q": "namespace first"}).json()
    assert any(h["doc_id"] == article["id"] for h in hits["results"])


def test_an_unknown_role_is_rejected(api_client) -> None:
    """Checked on an endpoint that actually resolves a user. Read-only
    listings take no user at all, which is why they accept any header."""
    response = api_client.post(
        "/api/knowledge/articles",
        json={"title": "t", "body": "b"},
        headers={"X-User-Role": "admin"},
    )
    assert response.status_code == 400
    assert "unknown role" in response.json()["detail"]


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------

def test_rule_listing_exposes_load_errors(api_client) -> None:
    body = api_client.get("/api/rules").json()
    assert len(body["rules"]) == 3
    assert body["load_errors"] == []


def test_an_invalid_rule_is_rejected_before_it_is_written(api_client, giver_headers) -> None:
    """A rule that would crash the engine must fail at the boundary, not
    at match time."""
    response = api_client.post(
        "/api/rules",
        json={"filename": "bad.yml", "content": "id: bad\ntitle: Bad\nlevel: high"},
        headers=giver_headers,
    )
    assert response.status_code == 422

    assert len(api_client.get("/api/rules").json()["rules"]) == 3


def test_an_invalid_condition_is_caught_by_validation(api_client) -> None:
    response = api_client.post("/api/rules/validate", json={
        "filename": "x.yml",
        "content": (
            "id: x\ntitle: X\ndescription: d\nlevel: high\n"
            "logsource:\n  source: k8s_audit\n"
            "detection:\n  selection:\n    verb: create\n"
            "condition: selection and not undefined_block\n"
        ),
    }).json()
    assert response["valid"] is False
    assert any("undefined" in e for e in response["errors"])


def test_a_valid_rule_uploads_and_loads(api_client, giver_headers) -> None:
    content = (
        "id: test_uploaded_rule\ntitle: Uploaded Test Rule\n"
        "description: Added through the API.\nlevel: low\n"
        "logsource:\n  source: k8s_audit\n"
        "detection:\n  selection:\n    verb: delete\n"
        "condition: selection\n"
    )
    response = api_client.post(
        "/api/rules", json={"filename": "test_uploaded_rule.yml", "content": content},
        headers=giver_headers,
    )
    assert response.status_code == 200
    assert response.json()["rule_id"] == "test_uploaded_rule"

    rule_ids = {r["id"] for r in api_client.get("/api/rules").json()["rules"]}
    assert "test_uploaded_rule" in rule_ids


@pytest.mark.parametrize("filename", ["../escape.yml", "../../etc/passwd.yml", "/abs/path.yml"])
def test_rule_uploads_cannot_escape_the_rules_directory(
    api_client, giver_headers, filename, tmp_path
) -> None:
    content = (
        "id: escaper\ntitle: E\ndescription: d\nlevel: low\n"
        "logsource:\n  source: k8s_audit\n"
        "detection:\n  selection:\n    verb: create\n"
        "condition: selection\n"
    )
    response = api_client.post(
        "/api/rules", json={"filename": filename, "content": content}, headers=giver_headers
    )
    # Either rejected outright, or the path component was stripped and the
    # file landed inside the rules directory -- never outside it.
    assert response.status_code in (200, 400)
    assert not (tmp_path / "escape.yml").exists()
    assert not (tmp_path.parent / "escape.yml").exists()


def test_rule_filenames_must_be_yaml(api_client, giver_headers) -> None:
    content = (
        "id: x\ntitle: X\ndescription: d\nlevel: low\n"
        "logsource:\n  source: k8s_audit\n"
        "detection:\n  selection:\n    verb: create\n"
        "condition: selection\n"
    )
    response = api_client.post(
        "/api/rules", json={"filename": "evil.py", "content": content}, headers=giver_headers
    )
    assert response.status_code == 400


# --------------------------------------------------------------------------
# AI assistant
# --------------------------------------------------------------------------

def test_assistant_status_enumerates_its_restrictions(api_client) -> None:
    body = api_client.get("/api/assistant/status").json()
    assert "cannot execute remediation actions" in body["restrictions"]
    assert "cannot decide whether an event is malicious" in body["restrictions"]


def test_explaining_an_alert_returns_a_summary_with_citations(api_client) -> None:
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert_id = api_client.get("/api/alerts").json()[0]["alert_id"]

    body = api_client.post(f"/api/assistant/explain/{alert_id}").json()
    assert body["summary"]
    assert body["documents"]
    assert all(d["doc_id"] and d["title"] for d in body["documents"])
    assert "deterministic rule engine, not by this model" in body["disclaimer"]


def test_the_prompt_is_inspectable(api_client) -> None:
    """'What is the AI allowed to see?' should be answerable without
    reading Python."""
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert_id = api_client.get("/api/alerts").json()[0]["alert_id"]

    body = api_client.get(f"/api/assistant/prompt/{alert_id}").json()
    assert "ALREADY decided" in body["prompt"]


def test_explaining_an_unknown_alert_returns_404(api_client) -> None:
    assert api_client.post("/api/assistant/explain/nope").status_code == 404


# --------------------------------------------------------------------------
# actions: the human-in-the-loop boundary
# --------------------------------------------------------------------------

def test_actions_require_explicit_confirmation(api_client) -> None:
    response = api_client.post(
        "/api/actions/isolate_pod",
        json={"parameters": {"namespace": "default", "pod": "p"}},
    )
    assert response.status_code == 400
    assert "confirmation" in response.json()["detail"]


def test_a_confirmed_action_runs_in_dry_run_and_is_logged(api_client, winner_headers) -> None:
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert_id = api_client.get("/api/alerts").json()[0]["alert_id"]

    response = api_client.post(
        "/api/actions/isolate_pod",
        json={"parameters": {"namespace": "payments", "pod": "evil-pod"},
              "alert_id": alert_id, "confirmed": True},
        headers=winner_headers,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["dry_run"] is True
    assert body["command"][:3] == ["kubectl", "label", "pod"]
    assert body["executed_by"] == "junior"

    log = api_client.get("/api/actions/log", params={"alert_id": alert_id}).json()
    assert len(log) == 1
    assert log[0]["executed_by"] == "junior"
    assert log[0]["executed_by_role"] == "knowledge_winner"


def test_destructive_actions_require_a_senior(api_client, winner_headers, giver_headers) -> None:
    """Reversible containment stays with the on-call engineer holding the
    incident; hard-to-undo actions need a Giver."""
    payload = {"parameters": {"user": "svc", "access_key_id": "AKIA1"}, "confirmed": True}

    denied = api_client.post("/api/actions/disable_access_key", json=payload,
                             headers=winner_headers)
    assert denied.status_code == 403
    assert "destructive" in denied.json()["detail"]

    allowed = api_client.post("/api/actions/disable_access_key", json=payload,
                              headers=giver_headers)
    assert allowed.status_code == 200


def test_unknown_actions_are_404_not_executed(api_client, giver_headers) -> None:
    response = api_client.post(
        "/api/actions/rm_rf", json={"parameters": {}, "confirmed": True}, headers=giver_headers
    )
    assert response.status_code == 404


def test_invalid_action_parameters_are_422(api_client, giver_headers) -> None:
    response = api_client.post(
        "/api/actions/isolate_pod",
        json={"parameters": {"namespace": "only-one"}, "confirmed": True},
        headers=giver_headers,
    )
    assert response.status_code == 422


# --------------------------------------------------------------------------
# the full loop
# --------------------------------------------------------------------------

def test_detect_triage_contain_document_and_learn(api_client, giver_headers) -> None:
    """One pass through the whole architecture, in the order a real
    incident would take it."""
    # 1. Deterministic detection.
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert = next(a for a in api_client.get("/api/alerts").json()
                 if a["rule_id"] == "k8s_privileged_pod_creation")
    alert_id = alert["alert_id"]
    assert alert["phase"] == "detection"

    # 2. The knowledge layer supplies the documented response.
    context = api_client.get(f"/api/alerts/{alert_id}/context").json()
    assert context["playbook"]["steps"][1]["action_name"] == "isolate_pod"

    # 3. The AI explains, citing what it read.
    explanation = api_client.post(f"/api/assistant/explain/{alert_id}").json()
    assert explanation["documents"]

    # 4. A human advances the phase and contains.
    api_client.patch(f"/api/alerts/{alert_id}/triage", json={"phase": "containment"})
    api_client.post(
        "/api/actions/isolate_pod",
        json={"parameters": {"namespace": "default", "pod": "innocuous-looking-pod"},
              "alert_id": alert_id, "confirmed": True},
        headers=giver_headers,
    )

    # 5. The write-up closes the incident.
    report = api_client.put(
        f"/api/alerts/{alert_id}/incident",
        json={"title": "Privileged pod created by builder SA",
              "notes": "Helm chart requested privileged mode by mistake.",
              "report": "Root cause: chart default. Fixed in chart v2.",
              "status": "resolved", "phase": "post_incident"},
        headers=giver_headers,
    ).json()
    assert report["status"] == "resolved"

    final = api_client.get(f"/api/alerts/{alert_id}").json()
    assert final["status"] == "resolved"
    assert final["phase"] == "post_incident"

    # 6. The learning loop: that write-up is now retrievable context.
    hits = api_client.get("/api/knowledge/search", params={"q": "Helm chart privileged"}).json()
    assert any(h["doc_type"] == "incident" for h in hits["results"])
