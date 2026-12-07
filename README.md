# Sentinel — Ransomware Early-Warning Platform

Sentinel is a multi-tenant, endpoint-to-cloud ransomware detection and automated containment platform. Lightweight Python endpoint agents monitor protected directories using 5-second sliding behavioural windows, score activity with a two-layer detection engine (deterministic heuristics + a centrally trained scikit-learn Random Forest), lock compromised folders read-only while backing up untouched files, log every detection locally to SQLite, and stream real-time incidents over REST and WebSockets to a dark SOC web dashboard with Email (SMTP) and Telegram alerting.

---

## Run Locally in 3 Commands

```bash
pip install -r requirements.txt
python server/train_model.py
python run_demo.py
```

`run_demo.py` automatically:
1. Trains `models/model.pkl` + `models/metrics.json` + charts if missing.
2. Builds `dashboard/dist` if not yet built.
3. Seeds the local SQLite database (`sentinel.db`) with demo organization `Acme Security Corp`, users, and enrollment key `snl_enroll_demo_acme_2026`.
4. Starts the FastAPI server (`http://localhost:8000`) and enrolls + launches the endpoint agent watching `./sandbox` in a background thread.

Open **http://localhost:8000** (redirects to the SOC UI) or **http://localhost:8000/docs** (Swagger API docs).

### Seeded Demo Credentials
- **Organization:** `Acme Security Corp` (plus `Northstar Health Systems` for testing the organization switcher)
- **Owner:** `owner@acme.sec` / `SentinelDemo!2026`
- **Admin:** `admin@acme.sec` / `SentinelDemo!2026`
- **Analyst (Read-Only):** `analyst@acme.sec` / `SentinelDemo!2026`
- **Demo Enrollment Key:** `snl_enroll_demo_acme_2026`

---

## Architecture

```mermaid
flowchart LR
    subgraph Endpoint["Protected Endpoint (Windows / Linux)"]
        FS["Protected Folder / Sandbox"] --> W["Watchdog + psutil Attribution"]
        W --> FE["5s Sliding Window Feature Extractor<br/>(events/s, renames/s, entropy, new/s, ext-change/s, ransom notes)"]
        FE --> L1["Layer 1: Deterministic Rules<br/>(Ransom notes & Rename/Entropy Thresholds)"]
        L1 --> L2["Layer 2: Random Forest<br/>(model.pkl synced from Cloud or local fallback)"]
        L2 -->|Confirmed Threat| RESP["Local Containment & Popup<br/>Tkinter Alert • Stop PID • Backup • Read-Only Lock"]
        L2 -->|Offline Audit| SQLITE[("agent/.sentinel/events.db")]
        L2 -->|Telemetry & Alerts| CLIENT["REST Client (X-Agent-API-Key)"]
    end

    subgraph Cloud["Sentinel Cloud Server (FastAPI + PostgreSQL / SQLite)"]
        API["Versioned REST API (/api/v1)<br/>Rate Limiter • JWT + Org RBAC"]
        DB[("Database<br/>Multi-Tenant Isolated")]
        WS["Tenant-Scoped WebSocket"]
        ALERTS["Alert Dispatcher<br/>SMTP Email + Telegram Bot"]
        ML["train_model.py + Model Registry<br/>(model.pkl • metrics.json • PNG charts)"]
    end

    CLIENT -->|POST /api/v1/telemetry| API
    CLIENT -->|GET /api/v1/models/latest| ML
    API --> DB
    API --> WS
    API --> ALERTS
    WS -->|Live Charts & Alerts| UI["SOC React Dashboard<br/>(Chart.js • Incident Drawer • Safe Demo)"]
```

---

## SOC Dashboard Screenshots

All screens use a unified 4-tier severity scale (`Low`, `Medium`, `High`, `Critical`), live WebSocket streaming, and responsive layouts (`Overview`, `Incidents`, `Machines`, `Model`, `Alert rules`, `Attack simulation`, `Team`).

| Overview | Incidents Drawer |
| --- | --- |
| ![Sentinel Overview](docs/img/overview.png) | ![Sentinel Incident Drawer](docs/img/incident-drawer.png) |

| Model Evaluation | Attack Simulation |
| --- | --- |
| ![Sentinel Model](docs/img/model.png) | ![Sentinel Attack Simulation](docs/img/simulation.png) |

---

## Severity & Risk Scale

Every 5-second behavioural window receives a `0–100` risk score mapped consistently across backend, endpoint agent, and dashboard UI:

| Severity | Score Range | Meaning & Action |
| --- | --- | --- |
| **Low** | `0 – 39` | Normal office, IDE, or baseline file activity; no alerts triggered. |
| **Medium** | `40 – 69` | Borderline or single-layer anomaly (e.g., isolated warning); logged for analyst review. |
| **High** | `70 – 89` | Strong ransomware indicators; fires SOC alert and local containment actions. |
| **Critical** | `90 – 100` | Multi-layer detection or mass high-entropy rename + ransom note burst; triggers immediate containment, read-only folder lock, clean backup, and one-click **Stop Process**. |

---

## 60-Second Safe Simulation Demo Flow

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for the presenter script, or run:

```bash
# 1. Normal activity baseline (0 alerts, Low risk)
python sentinel.py simulate --mode normal --path sandbox --cycles 4

# 2. Safe attack simulation (.locked/.encrypted + XOR entropy + HOW_TO_DECRYPT.txt)
python sentinel.py simulate --mode attack --path sandbox --hold-seconds 25

# 3. Inspect endpoint offline SQLite event log
python sentinel.py events --last 20

# 4. Restore sandbox byte-for-byte
python sentinel.py restore --path sandbox
```

---

## ML Training Pipeline & Limitations

```bash
python server/train_model.py --output-dir ./models --version v1.0.0
```

`train_model.py` generates a realistic labelled dataset combining sandbox simulator measurements with overlapping benign workloads (office edits, software installers, backup tools, ZIP archives, and video exports), evaluates on a **25% stratified holdout** plus **5-fold stratified cross-validation**, and saves `model.pkl`, `metrics.json`, `model_metadata.json`, `confusion_matrix.png`, and `feature_importance.png`.

> **Limitations:** The classifier is trained on synthetic and sandbox-simulated telemetry windows rather than large-scale enterprise malware captures. While overlapping benign scenarios (ZIP, video export, installers, backups) are modelled to reduce false positives, real-world production deployments should fine-tune thresholds and retrain on organization-specific baseline telemetry.

---

## Docker Compose Deployment

```bash
cp .env.example .env
docker compose up --build
```

Launches PostgreSQL 16, FastAPI Cloud Server (with built React dashboard), and a demo Endpoint Agent container watching `/sandbox`.

---

## API Overview (`/api/v1`)

Interactive OpenAPI/Swagger documentation is available at `/docs`.

| Group | Endpoints | Auth |
| --- | --- | --- |
| **Auth** | `POST /auth/signup`, `POST /auth/login`, `GET /auth/me` | Public / JWT |
| **Organizations** | `GET/POST /organizations`, `GET/POST/PATCH/DELETE /organizations/members` | JWT + Org RBAC |
| **Enrollment Keys** | `GET/POST /enrollment-keys`, `POST /enrollment-keys/{id}/revoke` | JWT (Owner/Admin) |
| **Agents** | `POST /agents/enroll`, `POST /agents/heartbeat`, `GET/POST /agents/commands`, `POST /agents/{id}/backup`, `POST /agents/{id}/restore-sandbox` | Enrollment Key / Agent API Key / JWT |
| **Telemetry** | `GET /telemetry?window=1m\|15m\|1h`, `POST /telemetry` | JWT / Agent API Key (`X-Agent-API-Key`) |
| **Incidents** | `GET /incidents`, `GET /incidents/export` (CSV), `PATCH /incidents/{id}`, `POST /incidents/{id}/stop-process`, `POST /incidents/{id}/backup` | JWT + Org RBAC |
| **Stats & Models** | `GET /stats`, `GET /models/latest`, `GET /models/{version}/download`, `GET /models/confusion-matrix`, `GET /models/feature-importance` | JWT / Agent API Key |
| **Live Stream** | `WS /api/v1/ws?token=...&org_id=...` | JWT + Org Membership |
