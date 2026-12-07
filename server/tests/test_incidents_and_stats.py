"""Tests for incident filtering, CSV export, and fleet statistics."""


def test_incidents_filter_csv_export_and_stats(client):
    signup = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "ops@shield.dev",
            "full_name": "Ops Lead",
            "password": "Password!2026",
            "organization_name": "Shield Ops",
        },
    ).json()
    org_id = signup["user"]["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {signup['access_token']}", "X-Organization-ID": org_id}

    ek = client.post("/api/v1/enrollment-keys", headers=headers, json={"label": "Fleet"}).json()
    agent = client.post(
        "/api/v1/agents/enroll",
        json={"enrollment_key": ek["raw_key"], "hostname": "db-node-01", "os": "Linux"},
    ).json()
    ag_headers = {"X-Agent-API-Key": agent["api_key"]}

    client.post(
        "/api/v1/telemetry",
        headers=ag_headers,
        json={
            "events_per_sec": 10.0,
            "renames_per_sec": 4.5,
            "avg_entropy": 7.8,
            "new_file_rate": 0.2,
            "extension_change_rate": 4.5,
            "total_events": 50,
            "is_ransomware": True,
            "severity": "critical",
            "detection_layer": "both",
            "ml_probability": 0.95,
            "risk_score": 95,
            "affected_files": ["a.txt.locked"],
        },
    )

    filtered = client.get("/api/v1/incidents?severity=critical", headers=headers)
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1

    empty = client.get("/api/v1/incidents?severity=low", headers=headers)
    assert empty.status_code == 200
    assert empty.json() == []

    csv_resp = client.get("/api/v1/incidents/export", headers=headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    lines = csv_resp.text.strip().splitlines()
    assert len(lines) == 2
    assert "db-node-01" in lines[1]

    stats = client.get("/api/v1/stats", headers=headers).json()
    assert stats["total_agents"] == 1
    assert stats["alert_agents"] == 1
    assert stats["total_incidents"] == 1
    assert stats["layer_breakdown"]["both"] == 1
    assert stats["top_affected_machines"][0]["hostname"] == "db-node-01"
