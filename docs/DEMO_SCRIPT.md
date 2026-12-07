# Sentinel — 60-Second Live Demo Script

**Goal:** Prove zero false positives on normal activity, sub-5-second detection with process attribution and **High** risk on a simulated attack, one-click process stop, and exact byte-for-byte restoration.

---

### Setup (Before Presenting)
Run the one-command launcher from the repository root:
```bash
python run_demo.py
```
Open **http://localhost:8000** in the browser and sign in with `owner@acme.sec` / `SentinelDemo!2026`. Keep the **SOC Overview** tab open so the live WebSocket chart is visible.

---

### 0:00 – 0:15 | Step 1: Normal Activity (Zero Alerts)
In a second terminal:
```bash
cd agent
python -m sentinel_agent.cli simulate --mode normal --path ../sandbox --cycles 4
```
- **Show:** The **Live Endpoint Behavioural Activity** chart updates in real time (`events/s ~1`, `avg_entropy ~4.3`), Risk Gauge stays **Low Risk**, and **0 incidents** are raised.

### 0:15 – 0:35 | Step 2: Launch Safe Ransomware Attack & Alert Popup
Run the reversible attack simulator (with `--hold-seconds 25` so the process stays alive for termination):
```bash
python -m sentinel_agent.cli simulate --mode attack --path ../sandbox --hold-seconds 25
```
- **Show within ~2–5 seconds:**
  - Fake ransom note `HOW_TO_DECRYPT.txt` drops and files rename to `.locked` / `.encrypted` with entropy `~7.9`.
  - **Local Endpoint Popup** (Tkinter) + **Web SOC Alert Popup** appear immediately showing **High Risk**, Risk Score (`90+`), and responsible process **`python.exe` (PID ...)**.
  - Agent automatically backs up untouched files and locks `./sandbox` read-only.

### 0:35 – 0:50 | Step 3: One-Click Stop Process
- Click **Stop Process** in the SOC Alert Popup (or open the Incident Drawer and click **Stop Process**).
- **Show:** Confirmation banner `"Confirmed process python.exe (PID ...) terminated"` appears, and the simulator terminal exits immediately.
- Optional: Run `python -m sentinel_agent.cli events --last 5` to show the offline SQLite audit log in `agent/.sentinel/events.db`.

### 0:50 – 0:60 | Step 4: Restore Sandbox Cleanly
- Click **Restore Sandbox** on the **Safe Attack Demo** page (or run `python -m sentinel_agent.cli restore --path ../sandbox`).
- **Show:** Toast confirms restoration, all `.locked`/`.encrypted` files are decoded byte-for-byte, `HOW_TO_DECRYPT.txt` is removed, and the host returns to **Online / Low Risk**.
