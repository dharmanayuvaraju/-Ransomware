# Sentinel — Ransomware Early-Warning Platform

Sentinel is a multi-tenant, endpoint-to-cloud ransomware detection and automated containment platform. Lightweight Python endpoint agents monitor protected directories using 5-second sliding behavioural windows, score activity with a two-layer detection engine (deterministic heuristics + a centrally trained scikit-learn Random Forest), lock compromised folders read-only while backing up untouched files, and stream real-time incidents over REST and WebSockets to a dark SOC web dashboard with Email (SMTP) and Telegram alerting.

---

## Architecture

```mermaid
flowchart LR
    subgraph Endpoint["Protected Endpoint (Windows / Linux)"]
        FS["Protected Folder / Sandbox"] --> W["Watchdog Observer"]
        W --> FE["5s Sliding Window Feature Extractor<br/>(events/s, renames/s, entropy, new/s, ext-change/s)"]
        FE --> L1["Layer 1: Deterministic Rules<br/>(Rename-rate & Entropy Thresholds)"]
        L1 --> L2["Layer 2: Random Forest<br/>(model.pkl synced from Cloud)"]
        L2 -->|Confirmed Threat| RESP["Local Containment Responder<br/>1. Backup untouched files<br/>2. Lock folder read-only"]
        L2 -->|Telemetry & Alerts| CLIENT["REST Client (X-Agent-API-Key)"]
    end

    subgraph Cloud["Sentinel Cloud Server (FastAPI + PostgreSQL)"]
        API["Versioned REST API (/api/v1)<br/>Rate Limiter • JWT + Org RBAC"]
        DB[("PostgreSQL<br/>Multi-Tenant Isolated")]
        WS["Tenant-Scoped WebSocket"]
        ALERTS["Alert Dispatcher<br/>SMTP Email + Telegram Bot"]
        ML["train_model.py + Model Registry<br/>(model.pkl + feature_importance.png)"]
    end

    CLIENT -->|POST /api/v1/telemetry| API
    CLIENT -->|GET /api/v1/models/latest| ML
    API --> DB
    API --> WS
    API --> ALERTS
    WS -->|Live Alerts| UI["SOC React Dashboard<br/>(Chart.js • Incident Drawer • Safe Demo)"]
```

---

## Quick Start (One-Command Docker Compose)

1. Copy `.env.example` to `.env` (and optionally configure SMTP or Telegram tokens):
   ```bash
   cp .env.example .env
   ```
2. Launch PostgreSQL, the FastAPI Cloud Server (with built React SOC UI + trained Random Forest model + seeded demo tenant), and the Demo Endpoint Agent:
   ```bash
   docker compose up --build
   ```
3. Open the SOC Dashboard at **http://localhost:8000** and Swagger API docs at **http://localhost:8000/docs**.

### Seeded Demo Credentials
- **Organization**: `Acme Security Corp` (plus `Northstar Health Systems` for testing the organization switcher)
- **Owner**: `owner@acme.sec` / `SentinelDemo!2026`
- **Admin**: `admin@acme.sec` / `SentinelDemo!2026`
- **Analyst (Read-Only)**: `analyst@acme.sec` / `SentinelDemo!2026`
- **Demo Enrollment Key**: `snl_enroll_demo_acme_2026`

---

## How to Enroll a New Endpoint Agent

1. Sign in as an **Owner** or **Admin** on the SOC dashboard.
2. Navigate to **Protected Machines** and click **Enroll New Machine** to generate a single/multi-use enrollment key.
3. On the target endpoint (Windows or Linux, no admin privileges required for sandbox mode):
   ```bash
   cd agent
   pip install -r requirements.txt
   python -m sentinel_agent.cli init-sandbox --path ./sandbox
   python -m sentinel_agent.cli enroll --server-url http://localhost:8000 --key <ENROLLMENT_KEY> --watch-path ./sandbox
   python -m sentinel_agent.cli run --server-url http://localhost:8000 --watch-path ./sandbox
   ```
   The agent persists its issued `agent_id` and `api_key` in `.sentinel/agent_state.json`, downloads the active `model.pkl` from `/api/v1/models/{version}/download`, and begins streaming heartbeats and 5-second window telemetry.

---

## 2-Minute Safe Simulation Demo Flow

Sentinel includes a **Safe Simulator** with a hard-coded path boundary guard (`.sentinel_sandbox` marker + path containment check) that refuses to execute outside its designated sandbox folder. No real malware is present anywhere.

1. **Normal Activity Baseline (0:00 – 0:30)**
   Run benign document edits inside the demo container (or local agent):
   ```bash
   docker compose exec agent python -m sentinel_agent.cli simulate --mode normal --cycles 5
   ```
   Observe low-entropy telemetry frames (`avg_entropy ~4.2`) streaming into the **SOC Overview** live feed without triggering false alarms.

2. **Launch Safe Ransomware Attack (0:30 – 0:45)**
   Trigger reversible XOR encryption + rapid `.locked` renaming inside `/sandbox`:
   ```bash
   docker compose exec agent python -m sentinel_agent.cli simulate --mode attack
   ```
   Within **< 5 seconds**:
   - The agent's two-layer detector fires (`rule` + `ml`).
   - Untouched files are copied to `/var/lib/sentinel/backup` and `/sandbox` is locked read-only.
   - The incident lands on the dashboard via WebSocket, updates the risk gauge & MTTA, and dispatches configured Email/Telegram alerts.

3. **Inspect Forensics & Restore Sandbox (0:45 – 2:00)**
   - Click the incident row in **Incident Timeline** to inspect measured features, rule triggers, affected `.locked` files, and containment actions in the slide-over drawer.
   - Restore the sandbox byte-for-byte:
     ```bash
     docker compose exec agent python -m sentinel_agent.cli restore
     ```
   - Click **Mark Resolved & Clear Host Alert** in the Incident Drawer to return the host to `online`.

---

## ML Training Pipeline (`train_model.py`)

To retrain the Random Forest classifier and regenerate the feature importance chart:

```bash
cd server
python train_model.py --output-dir ./models --version v1.0.0
```

`train_model.py` scripts benign office/installer activity alongside actual sandbox simulator runs, trains a `RandomForestClassifier`, evaluates on a 25% stratified holdout (printing accuracy, precision, recall, F1, and confusion matrix), and writes:
- `models/model.pkl` & `models/model_<version>.pkl`
- `models/model_metadata.json`
- `models/feature_importance.png`

---

## API Overview (`/api/v1`)

Interactive OpenAPI/Swagger documentation is available at `/docs`.

| Group | Endpoints | Auth |
| --- | --- | --- |
| **Auth** | `POST /auth/signup`, `POST /auth/login`, `GET /auth/me` | Public / JWT |
| **Organizations** | `GET/POST /organizations`, `GET/POST/PATCH/DELETE /organizations/members` | JWT + Org RBAC |
| **Enrollment Keys** | `GET/POST /enrollment-keys`, `POST /enrollment-keys/{id}/revoke` | JWT (Owner/Admin) |
| **Agents** | `POST /agents/enroll`, `POST /agents/heartbeat`, `GET/DELETE /agents`, `POST /agents/{id}/reset-status` | Enrollment Key / Agent API Key / JWT |
| **Telemetry** | `POST /telemetry` | Agent API Key (`X-Agent-API-Key`) |
| **Incidents** | `GET /incidents`, `GET /incidents/export` (CSV), `GET/PATCH /incidents/{id}` | JWT + Org RBAC |
| **Stats** | `GET /stats` | JWT + Org Context |
| **Notifications** | `GET/PUT /notifications`, `POST /notifications/test`, `GET /notifications/logs` | JWT + Org RBAC |
| **Models** | `GET /models/latest`, `GET /models/{version}/download`, `GET /models/feature-importance` | JWT or Agent API Key |
| **Live Stream** | `WS /api/v1/ws?token=...&org_id=...` | JWT + Org Membership |
