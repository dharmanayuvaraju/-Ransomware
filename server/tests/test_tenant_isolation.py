"""Tests verifying strict multi-tenant data isolation between organizations."""


def test_cross_tenant_isolation(client):
    org_a = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "usera@orga.com",
            "full_name": "Org A Owner",
            "password": "PasswordA!2026",
            "organization_name": "Org A",
        },
    ).json()
    org_b = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "userb@orgb.com",
            "full_name": "Org B Owner",
            "password": "PasswordB!2026",
            "organization_name": "Org B",
        },
    ).json()

    org_a_id = org_a["user"]["organizations"][0]["id"]
    org_b_id = org_b["user"]["organizations"][0]["id"]
    headers_a = {"Authorization": f"Bearer {org_a['access_token']}", "X-Organization-ID": org_a_id}
    headers_b = {"Authorization": f"Bearer {org_b['access_token']}", "X-Organization-ID": org_b_id}

    # Org A creates an enrollment key and enrolls a machine
    key_a = client.post(
        "/api/v1/enrollment-keys",
        headers=headers_a,
        json={"label": "Org A Key"},
    ).json()["raw_key"]

    enrolled = client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_key": key_a,
            "hostname": "secret-org-a-host",
            "os": "Linux",
            "watched_path": "/sandbox",
        },
    ).json()
    agent_a_id = enrolled["agent_id"]

    # Org B user trying to pass X-Organization-ID of Org A gets 403
    spoof = client.get(
        "/api/v1/agents",
        headers={"Authorization": f"Bearer {org_b['access_token']}", "X-Organization-ID": org_a_id},
    )
    assert spoof.status_code == 403

    # Org B listing its own agents sees 0 agents
    agents_b = client.get("/api/v1/agents", headers=headers_b).json()
    assert agents_b == []

    # Org B fetching Org A's agent ID directly gets 404
    direct = client.get(f"/api/v1/agents/{agent_a_id}", headers=headers_b)
    assert direct.status_code == 404
