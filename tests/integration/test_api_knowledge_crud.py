"""CRUD paths through the Knowledge Hub, including the role boundaries."""

from __future__ import annotations


def test_article_lifecycle(api_client, winner_headers, giver_headers) -> None:
    created = api_client.post(
        "/api/knowledge/articles",
        json={"title": "Draft", "body": "First version.", "phase": "containment",
              "tags": ["k8s"]},
        headers=winner_headers,
    ).json()

    fetched = api_client.get(f"/api/knowledge/articles/{created['id']}").json()
    assert fetched["body"] == "First version."
    assert fetched["phase"] == "containment"

    updated = api_client.put(
        f"/api/knowledge/articles/{created['id']}",
        json={"title": "Draft", "body": "Second version.", "tags": ["k8s", "revised"]},
        headers=winner_headers,
    ).json()
    assert updated["body"] == "Second version."

    # Deleting someone's documented experience is a curation call.
    assert api_client.delete(
        f"/api/knowledge/articles/{created['id']}", headers=winner_headers
    ).status_code == 403
    assert api_client.delete(
        f"/api/knowledge/articles/{created['id']}", headers=giver_headers
    ).json() == {"deleted": True}
    assert api_client.get(f"/api/knowledge/articles/{created['id']}").status_code == 404


def test_updating_a_missing_article_is_404(api_client, winner_headers) -> None:
    response = api_client.put(
        "/api/knowledge/articles/nope", json={"title": "t", "body": "b"}, headers=winner_headers
    )
    assert response.status_code == 404


def test_playbook_read_and_delete(api_client, giver_headers) -> None:
    playbook = api_client.get("/api/knowledge/playbooks/pb_k8s_privileged_pod").json()
    assert playbook["rule_id"] == "k8s_privileged_pod_creation"
    assert api_client.get("/api/knowledge/playbooks/nope").status_code == 404

    assert api_client.delete(
        "/api/knowledge/playbooks/pb_k8s_privileged_pod", headers=giver_headers
    ).json() == {"deleted": True}


def test_playbook_body_id_must_match_the_url(api_client, giver_headers) -> None:
    playbook = api_client.get("/api/knowledge/playbooks/pb_k8s_privileged_pod").json()
    response = api_client.put(
        "/api/knowledge/playbooks/some_other_id", json=playbook, headers=giver_headers
    )
    assert response.status_code == 400


def test_contact_matrix_is_readable_and_giver_writable(api_client, giver_headers,
                                                       winner_headers) -> None:
    contacts = api_client.get("/api/knowledge/contacts").json()
    assert contacts

    new = {"id": "ct_new", "role_name": "forensics", "display_name": "Forensics",
           "channel": "#forensics", "escalation_order": 4, "threat_tags": ["exfiltration"]}
    assert api_client.put("/api/knowledge/contacts/ct_new", json=new,
                          headers=winner_headers).status_code == 403
    assert api_client.put("/api/knowledge/contacts/ct_new", json=new,
                          headers=giver_headers).status_code == 200

    assert api_client.put("/api/knowledge/contacts/mismatch", json=new,
                          headers=giver_headers).status_code == 400


def test_incidents_are_listable(api_client, giver_headers) -> None:
    api_client.post("/api/rules/scan", json={"limit": 20000})
    alert_id = api_client.get("/api/alerts").json()[0]["alert_id"]

    assert api_client.get(f"/api/alerts/{alert_id}/incident").json() is None

    api_client.put(
        f"/api/alerts/{alert_id}/incident",
        json={"title": "Investigated", "notes": "n"}, headers=giver_headers,
    )
    incidents = api_client.get("/api/knowledge/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["alert_id"] == alert_id


def test_incident_cannot_be_attached_to_a_missing_alert(api_client, giver_headers) -> None:
    response = api_client.put(
        "/api/alerts/nope/incident", json={"title": "t"}, headers=giver_headers
    )
    assert response.status_code == 404


def test_triaging_a_missing_alert_is_404(api_client) -> None:
    assert api_client.patch("/api/alerts/nope/triage", json={"status": "resolved"}).status_code == 404


def test_context_for_a_missing_alert_is_404(api_client) -> None:
    assert api_client.get("/api/alerts/nope/context").status_code == 404
    assert api_client.get("/api/assistant/prompt/nope").status_code == 404


def test_rule_detail_endpoint(api_client) -> None:
    body = api_client.get("/api/rules/k8s_privileged_pod_creation").json()
    assert body["rule"]["id"] == "k8s_privileged_pod_creation"
    assert body["playbook_id"] == "pb_k8s_privileged_pod"
    assert api_client.get("/api/rules/nope").status_code == 404


def test_reload_requires_a_giver_and_reports_counts(api_client, winner_headers,
                                                    giver_headers) -> None:
    assert api_client.post("/api/rules/reload", headers=winner_headers).status_code == 403
    body = api_client.post("/api/rules/reload", headers=giver_headers).json()
    assert body["loaded"] == 3
    assert body["errors"] == []


def test_scanning_a_single_source(api_client) -> None:
    body = api_client.post("/api/rules/scan", json={"source": "k8s_audit", "limit": 20000}).json()
    assert body["alerts_created"] == 1


def test_scan_reports_missing_log_files(api_client, tmp_path) -> None:
    """A missing log file is a visible gap, not a silent zero."""
    api_client.app.state.engine_state.data_dir = tmp_path / "empty"
    body = api_client.post("/api/rules/scan", json={"limit": 10}).json()
    assert body["events_scanned"] == 0
    assert len(body["errors"]) == 2


def test_uploading_non_mapping_yaml_is_rejected(api_client) -> None:
    body = api_client.post(
        "/api/rules/validate", json={"filename": "x.yml", "content": "- just\n- a\n- list"}
    ).json()
    assert body["valid"] is False
    assert "mapping" in body["errors"][0]


def test_uploading_broken_yaml_is_rejected(api_client) -> None:
    body = api_client.post(
        "/api/rules/validate", json={"filename": "x.yml", "content": "a: [1,\nb: {"}
    ).json()
    assert body["valid"] is False
    assert "invalid YAML" in body["errors"][0]
