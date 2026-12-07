"""Tests for agent enrollment, API key auth, telemetry ingest, and incident lifecycle."""

from datetime import datetime, timedelta, timezone


def test_enroll_heartbeat_telemetry_and_incident_resolution(client):
    signup = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "sec@acme.io",
            "full_name": "Sec Admin",
            "password": "Password!2026",
            "organization_name": "Acme",
        },
    ).json()
    org_id = signup["user"]["organizations"][0]["id"]
    user_headers = {"Authorization": f"Bearer {signup['access_token']}", "X-Organization-ID": org_id}

    # Generate enrollment key
    ek = client.post("/api/v1/enrollment-keys", headers=user_headers, json={"label": "Lab"}).json()
    assert ek["raw_key"].startswith("snl_enroll_")

    # Enroll agent
    enr = client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_key": ek["raw_key"],
            "hostname": "ws-lab-01",
            "os": "Windows 11",
            "watched_path": "C:\\sandbox",
        },
    )
    assert enr.status_code == 201
    agent_id = enr.json()["agent_id"]
    agent_key = enr.json()["api_key"]
    agent_headers = {"X-Agent-API-Key": agent_key}

    # Heartbeat
    hb = client.post("/api/v1/agents/heartbeat", headers=agent_headers, json={"status": "online"})
    assert hb.status_code == 200

    # Benign telemetry does not open an incident
    benign = client.post(
        "/api/v1/telemetry",
        headers=agent_headers,
        json={
            "events_per_sec": 0.8,
            "renames_per_sec": 0.0,
            "avg_entropy": 4.2,
            "new_file_rate": 0.2,
            "extension_change_rate": 0.0,
            "total_events": 4,
            "is_ransomware": False,
            "severity": "none",
            "detection_layer": "none",
            "ml_probability": 0.04,
            "risk_score": 5,
        },
    )
    assert benign.status_code == 201
    assert benign.json()["incident_id"] is None

    # Ransomware telemetry creates critical incident and flips agent status to alert
    attack_start = (datetime.now(timezone.utc) - timedelta(seconds=2.5)).isoformat()
    attack = client.post(
        "/api/v1/telemetry",
        headers=agent_headers,
        json={
            "attack_started_at": attack_start,
            "events_per_sec": 12.4,
            "renames_per_sec": 5.8,
            "avg_entropy": 7.89,
            "new_file_rate": 0.4,
            "extension_change_rate": 5.8,
            "ransom_note_count": 1,
            "ransom_note_files": ["C:\\sandbox\\HOW_TO_DECRYPT.txt"],
            "total_events": 62,
            "process_name": "python.exe",
            "process_pid": 54321,
            "is_ransomware": True,
            "severity": "critical",
            "risk_level": "High",
            "detection_layer": "both",
            "rule_reasons": ["Rapid renames + high entropy", "Ransom note drop detected"],
            "ml_probability": 0.98,
            "risk_score": 98,
            "affected_files": ["invoice.pdf.locked"],
            "response_actions": {"folder_locked": True, "files_backed_up": 12, "actions_taken": ["Locked folder"]},
        },
    )
    assert attack.status_code == 201
    inc_id = attack.json()["incident_id"]
    assert inc_id is not None
    assert attack.json()["mtta_seconds"] >= 2.0

    # Incident reflects process attribution and High risk level
    inc_detail = client.get(f"/api/v1/incidents/{inc_id}", headers=user_headers).json()
    assert inc_detail["process_name"] == "python.exe"
    assert inc_detail["process_pid"] == 54321
    assert inc_detail["risk_level"] == "High"

    # One-click process stop queued from dashboard -> polled & acked by agent
    stop_resp = client.post(f"/api/v1/incidents/{inc_id}/stop-process", headers=user_headers)
    assert stop_resp.status_code == 201
    cmd_id = stop_resp.json()["id"]
    assert stop_resp.json()["target_pid"] == 54321

    pending = client.get("/api/v1/agents/commands", headers=agent_headers).json()
    assert len(pending) == 1 and pending[0]["id"] == cmd_id

    ack = client.post(
        f"/api/v1/agents/commands/{cmd_id}/ack",
        headers=agent_headers,
        json={"success": True, "result_message": "Confirmed process python.exe (PID 54321) terminated"},
    )
    assert ack.status_code == 200
    assert ack.json()["status"] == "executed"

    inc_after_stop = client.get(f"/api/v1/incidents/{inc_id}", headers=user_headers).json()
    assert inc_after_stop["response_actions"]["process_stopped"] is True
    assert inc_after_stop["response_actions"]["stopped_pid"] == 54321

    # Agent should show status == alert
    agent_info = client.get(f"/api/v1/agents/{agent_id}", headers=user_headers).json()
    assert agent_info["status"] == "alert"
    assert agent_info["open_incidents"] == 1

    # Resolve incident -> agent returns to online
    res = client.patch(
        f"/api/v1/incidents/{inc_id}",
        headers=user_headers,
        json={"status": "resolved"},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "resolved"

    agent_after = client.get(f"/api/v1/agents/{agent_id}", headers=user_headers).json()
    assert agent_after["status"] == "online"

    # Telemetry history endpoint returns recorded samples for chart pre-fill
    history = client.get("/api/v1/telemetry?window=1m&limit=60", headers=user_headers)
    assert history.status_code == 200
    samples = history.json()
    assert len(samples) == 2
    assert samples[0]["is_ransomware"] is False
    assert samples[1]["is_ransomware"] is True
