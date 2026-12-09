# Sentinel — Ransomware Early-Warning System

Sentinel is a single-machine Python and Flask ransomware early-warning application that detects encryption attacks in real time using file-behaviour analysis and Machine Learning, then isolates the threat automatically.

## What It Does

- **Behaviour-Based Detection:** Monitors `./sandbox` continuously over sliding 5-second windows measuring file-change rate, mass `.locked`/`.encrypted` renames, Shannon entropy (`0.0–8.0` bits/byte), and ransom-note drops (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`), attributed to the responsible OS process and PID via `psutil`.
- **Two-Layer Engine (Rules + Random Forest):** Evaluates fast deterministic heuristics first and then scores each window with a centrally trained `scikit-learn` Random Forest (`models/model.pkl`), classifying activity into **Low** (`0–34`), **Medium** (`35–69`), or **High** (`70–100`) risk.
- **Automatic Containment & Safe Restore:** On a confirmed detection, untouched clean files are backed up to `.sentinel_backup/`, `./sandbox` is locked read-only, the event is written to local SQLite (`agent/.sentinel/events.db`), an optional SMTP alert email is sent if configured, and the UI lets the user stop the offending process and restore every encrypted file byte-for-byte.

## Architecture Diagram

```text
+-----------------------------------------------------------------------+
|  Protected Folder (./sandbox)                                         |
|    `-- watchdog Observer + psutil Process & PID Attribution           |
+----------------------------------+------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  5-Second Sliding Window & Two-Layer Detection Engine                 |
|    1. Rule Checks (ransom notes, rename rate + Shannon entropy >= 6.8)|
|    2. Random Forest Classifier (models/model.pkl) -> Score (0-100)    |
+----------------------------------+------------------------------------+
                                   |
            +----------------------+----------------------+
            v                                             v
+-------------------------------+       +-------------------------------+
| Automated Containment         |       | Flask Backend & SOC Dashboard |
| - Copy clean files to backup  |       | - app.py (localhost:5000)     |
| - Lock ./sandbox read-only    |       | - templates/index.html        |
| - Guarded kill by PID         |       | - SQLite log (events.db)      |
+-------------------------------+       +-------------------------------+
```

## How to Run and Test

1. Install Python dependencies: `pip install -r requirements.txt`
2. Start Sentinel (auto-trains the ML model and seeds `./sandbox` on first run): `python app.py`
3. Open `http://localhost:5000` in your browser and verify the status pill shows **Monitoring**.
4. Click **Simulate Attack** to launch the reversible sandbox ransomware burst.
5. Watch the risk chart spike, the red **High Risk** alert banner appear, and automatic containment run.
6. Optionally click **Stop Suspicious Process** to terminate the simulator PID mid-attack.
7. Click **Restore Files** to unlock `./sandbox` and recover every file byte-for-byte.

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
cd agent
pytest
```
