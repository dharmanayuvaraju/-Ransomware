"""Tests for user signup, bcrypt/JWT login, and organization RBAC roles."""


def _signup(client, email: str, org_name: str, password: str = "StrongPass!2026"):
    resp = client.post(
        "/api/v1/auth/signup",
        json={
            "email": email,
            "full_name": "Test Operator",
            "password": password,
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_signup_login_and_me_flow(client):
    data = _signup(client, "alice@corp.io", "Alpha Corp")
    token = data["access_token"]
    assert data["user"]["email"] == "alice@corp.io"
    assert len(data["user"]["organizations"]) == 1
    assert data["user"]["organizations"][0]["role"] == "owner"

    # Bad password rejected
    bad = client.post("/api/v1/auth/login", json={"email": "alice@corp.io", "password": "wrong"})
    assert bad.status_code == 401

    # Good password returns JWT
    good = client.post("/api/v1/auth/login", json={"email": "alice@corp.io", "password": "StrongPass!2026"})
    assert good.status_code == 200
    assert good.json()["access_token"]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "alice@corp.io"


def test_rbac_analyst_is_readonly_and_admin_can_manage(client):
    owner_auth = _signup(client, "owner@corp.io", "RBAC Corp")
    owner_token = owner_auth["access_token"]
    org_id = owner_auth["user"]["organizations"][0]["id"]
    owner_headers = {"Authorization": f"Bearer {owner_token}", "X-Organization-ID": org_id}

    # Owner invites an analyst
    inv = client.post(
        "/api/v1/organizations/members",
        headers=owner_headers,
        json={
            "email": "analyst@corp.io",
            "full_name": "SOC Analyst",
            "password": "AnalystPass!2026",
            "role": "analyst",
        },
    )
    assert inv.status_code == 201

    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@corp.io", "password": "AnalystPass!2026"},
    ).json()
    analyst_headers = {
        "Authorization": f"Bearer {analyst_login['access_token']}",
        "X-Organization-ID": org_id,
    }

    # Analyst CAN read agents, stats, incidents
    assert client.get("/api/v1/agents", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/stats", headers=analyst_headers).status_code == 200

    # Analyst CANNOT create enrollment keys or modify alert settings
    denied_key = client.post(
        "/api/v1/enrollment-keys",
        headers=analyst_headers,
        json={"label": "Unauthorized"},
    )
    assert denied_key.status_code == 403

    denied_notif = client.put(
        "/api/v1/notifications",
        headers=analyst_headers,
        json={
            "email_enabled": True,
            "email_recipients": ["a@b.com"],
            "telegram_enabled": False,
            "telegram_chat_id": "",
            "min_severity": "high",
        },
    )
    assert denied_notif.status_code == 403

    # Owner CAN create enrollment key
    allowed_key = client.post(
        "/api/v1/enrollment-keys",
        headers=owner_headers,
        json={"label": "Production Servers"},
    )
    assert allowed_key.status_code == 201
