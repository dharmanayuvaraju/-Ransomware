# Sentinel — Ransomware Early-Warning & Response Platform

Sentinel is a single-machine Python and Flask ransomware early-warning and containment platform. It monitors endpoint file activity continuously in sliding 5-second windows, combines deterministic behavioural rules with a trained `scikit-learn` Random Forest (`models/model.pkl`), isolates threats automatically, tracks grouped incidents, answers analyst questions offline, and exports structured PDF incident reports.

## What It Does

- **Behaviour-Based Detection & Process Attribution:** Watches `./sandbox` continuously over 5-second sliding windows measuring event rate, mass `.locked`/`.encrypted` renames, Shannon entropy (`0.0–8.0` bits/byte), extension-change rate, and ransom-note drops (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`), attributed to the responsible OS process and PID via `psutil`.
- **Two-Layer Engine (Rules + Random Forest):** Evaluates deterministic heuristics and honeypot tripwires first, then scores each window with a Random Forest model (`models/model.pkl`), classifying activity into **Low** (`0–34`), **Medium** (`35–69`), or **High** (`70–100`) risk.
- **Rolling Pre-Attack Snapshot & Recovery:** Refreshes a verified SHA-256 clean snapshot in `.sentinel_backup/snapshot/` every 30 seconds while risk stays Low so containment protects untouched files reliably and **Restore files** recovers every file byte-for-byte.
- **Honeypot Canary Decoys:** Maintains five realistic decoy files inside `./sandbox/.vault/` (`passwords_backup.xlsx`, `wallet_recovery_seed.txt`, `payroll_2026_final.xlsx`, `board_minutes_confidential.docx`, `family_photos_backup.zip`) excluded from protected counts; touching any decoy raises an immediate **High** alert (`Decoy file touched`).
- **Ask Sentinel Assistant & PDF Reports:** Built-in analyst drawer (`POST /api/assistant`) explains events offline using real telemetry/incident records (with optional OpenAI-compatible LLM enhancement via `SENTINEL_LLM_API_KEY`), alongside one-click downloadable PDF reports (`GET /api/incidents/<id>/report.pdf`).

## Architecture Diagram

```text
+-----------------------------------------------------------------------+
|  Protected Folder (./sandbox) + Honeypot Decoys (./sandbox/.vault)   |
|    `-- watchdog Observer + psutil Process & PID Attribution           |
+----------------------------------+------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  5-Second Sliding Window & Two-Layer Detection Engine                 |
|    1. Rule & Honeypot Checks (decoys, ransom notes, mass rename+ent.) |
|    2. Random Forest Classifier (models/model.pkl) -> Score (0-100)    |
+----------------------------------+------------------------------------+
                                   |
            +----------------------+----------------------+
            v                                             v
+-------------------------------+       +-------------------------------+
| Snapshot & Automated Defense  |       | Flask Incident Room Console   |
| - 30s rolling SHA-256 backup  |       | - app.py (localhost:5000)     |
| - Lock ./sandbox read-only    |       | - Ask Sentinel + PDF reports  |
| - Guarded kill by PID         |       | - SQLite log + grouped alerts |
+-------------------------------+       +-------------------------------+
```

## How to Run and Test

> **Windows users:** If `python` is not recognized or opens Microsoft Store, substitute `py` for `python` (e.g. `py -m pip install -r requirements.txt` and `py app.py`). Pass `--port 5050` if port `5000` is occupied.

1. Install Python dependencies: `pip install -r requirements.txt`
2. Start Sentinel (auto-trains `models/model.pkl`, seeds `./sandbox`, arms honeypots, and snapshots files on first boot): `python app.py`
3. Open `http://localhost:5000` in your browser and confirm the Situation band reads **Low · Monitoring**.
4. Under **Drill controls**, click **Run attack drill** to launch the safe, sandbox-only attack burst.
5. Watch the Situation band flood vermilion, telemetry spike, honeypots trip, containment lock `./sandbox`, and **Ask Sentinel** (`A`) explain the incident.
6. Optionally click **Stop process** to terminate the attributed simulator PID, or export **Download incident report** (PDF).
7. Click **Restore files** (`R`) to unlock `./sandbox` and recover every file byte-for-byte with SHA-256 verification.

## Model Performance (`models/metrics.json`)

Metrics below are generated strictly by `train_model.py` (`918` training / `306` test windows, `RandomForestClassifier(n_estimators=150, max_depth=10)`):

| Metric | 25% Stratified Holdout | 5-Fold Cross-Validation (Mean +/- Std) |
| --- | --- | --- |
| Accuracy | `98.37%` (`0.9837`) | `98.69% +/- 0.87%` |
| Precision | `98.69%` (`0.9869`) | `98.57% +/- 1.35%` |
| Recall | `98.05%` (`0.9805`) | `98.86% +/- 0.97%` |
| F1 Score | `98.37%` (`0.9837`) | `98.71% +/- 0.85%` |

- **Confusion Matrix (Holdout):** `[[150, 2], [3, 151]]` (TN=150, FP=2, FN=3, TP=151)
- **Feature Importance:** `extension_change_rate` (41.1%), `renames_per_sec` (23.5%), `ransom_note_count` (15.2%), `avg_entropy` (10.9%), `events_per_sec` (4.7%), `new_file_rate` (4.6%)

> **Note on synthetic training data:** `train_model.py` combines real `./sandbox` simulator bursts with synthetic distributions modelling noisy normal workloads (office edits, installers, backups, ZIP archives, video exports). Production deployments should retrain on real host telemetry.

## Running Automated Tests

```bash
pytest agent/tests tests -v
```
