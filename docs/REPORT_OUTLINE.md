# Project Report Outline: Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

**Implementation:** Sentinel — Ransomware Early-Warning System (Python + Flask Edition)

---

## 1. Abstract

Ransomware attacks encrypt user and enterprise files at high speed before traditional signature-based antivirus tools can identify newly compiled or polymorphic variants. This project presents **Sentinel**, a **Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning** that detects malicious file-encryption activity in real time while an attack is still unfolding. A Python monitoring agent observes protected directories via `watchdog`, attributes filesystem mutations to active OS processes and PIDs using `psutil`, and extracts six behavioural features across sliding 5-second windows: events per second, renames per second, average Shannon entropy of modified content, new-file creation rate, extension-change rate, and ransom-note drop count (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`). Each window is scored by a two-layer detection engine—deterministic rules followed by a scikit-learn `RandomForestClassifier`—producing a clear **Low / Medium / High** risk level (`<35`, `35–69`, `70+`). On a confirmed detection, untouched files are backed up automatically, the protected directory is locked read-only, the event is logged in local SQLite (`events.db`), an optional SMTP alert email can be dispatched, and a lightweight **Flask** web dashboard (`templates/index.html`) displays live risk telemetry and allows terminating the offending process and restoring encrypted files byte-for-byte.

**Keywords:** ransomware, cyber security, early warning, behaviour analysis, file monitoring, entropy, machine learning, Random Forest, watchdog, Python

---

## 2. Objectives

1. Monitor protected directories in real time across Windows and Linux without requiring kernel drivers.
2. Quantify ransomware-like behaviour over sliding 5-second windows using file-event rates, extension mutation rates, Shannon entropy, ransom-note drops, and `psutil` process attribution.
3. Combine fast deterministic rules with a trained Random Forest classifier to detect attacks early with minimal false positives during normal office or software-installation activity.
4. Classify every activity window cleanly into **Low** (`0–34`), **Medium** (`35–69`), or **High** (`70–100`) risk levels.
5. Provide automated local containment (read-only folder lock + clean-file backup) alongside **Stop Suspicious Process** (kill by PID) from the Flask dashboard.
6. Persist an auditable local SQLite event log (`agent/.sentinel/events.db`) with timestamps, scores, layer triggers, PIDs, and response actions.
7. Ship a strictly sandboxed, reversible attack simulator for safe live demonstration and model validation.

---

## 3. Existing System and Disadvantages

| Limitation | Impact on Organizations |
| --- | --- |
| **Signature-based antivirus misses new ransomware** | Zero-day, packed, or recompiled ransomware variants bypass static hash and signature databases. |
| **Detection occurs too late** | Static scanners often trigger only after thousands of documents have already been encrypted and renamed. |
| **No immediate process stop option** | Alerts lack live PID attribution or a single-click stop mechanism to halt the active encryptor. |
| **No clear forensic event log** | Users lack a timeline showing which process modified which files, entropy spikes, and actions taken. |
| **Paid enterprise EDR tools are costly** | Commercial suites carry high licensing costs unsuitable for small organizations and student research labs. |

---

## 4. Proposed System and Advantages

| Advantage | How Sentinel Delivers It |
| --- | --- |
| **Early warning while attack is happening** | 5-second sliding windows catch encryption bursts within seconds of start. |
| **Behaviour-based detection** | Detects rapid renames, `.locked`/`.encrypted` extension changes, high Shannon entropy, and ransom note drops regardless of binary hash. |
| **Clear Low / Medium / High risk levels** | Every window, live canvas chart point, alert banner, and SQLite event row uses the consistent 3-tier scale. |
| **One-click stop + automated backups** | Identifies `process_name` + `PID` via `psutil`, stops the PID on click, backs up untouched files, and locks `./sandbox` read-only. |
| **Safe, reversible live demo** | Built-in simulator uses reversible SHA-256-counter XOR encoding and a strict `./sandbox` path guard. |
| **Low cost & lightweight Flask stack** | Built entirely on open-source Python, Flask, scikit-learn, watchdog, psutil, and SQLite with zero JS build tools. |

---

## 5. System Architecture & Modules

### Module 1: File Activity Monitoring (`agent/sentinel_agent/watcher.py`, `process_tracker.py`)
- Uses `watchdog` (`Observer`) to capture `created`, `modified`, `moved`, and `deleted` events recursively in `./sandbox`.
- Uses `psutil` (`open_files`, `cmdline`, and `io_counters` write-byte deltas) to attribute activity to the originating process name and PID.

### Module 2: Behaviour Analysis (`agent/sentinel_agent/features.py`, `entropy.py`)
- Computes Shannon entropy $H(X) = -\sum p_i \log_2 p_i$ (bits/byte, `0.0–8.0`) on modified/renamed file payloads.
- Aggregates 6 features per 5-second sliding window: `events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, and `ransom_note_count`.

### Module 3: Two-Layer Detection (`agent/sentinel_agent/detector.py`, `train_model.py`)
- **Layer 1 (Rules):** Triggers immediately on ransom note drops (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`), or rapid rename + high entropy thresholds.
- **Layer 2 (ML):** Trained 150-tree `RandomForestClassifier` (`models/model.pkl`) auto-trained by `train_model.py` if missing.
- Outputs `is_ransomware`, `risk_score` (`0–100`), `risk_level` (`Low` / `Medium` / `High`), and `detection_layer` (`rule` / `ml` / `both`).

### Module 4: Alert and Protection (`agent/sentinel_agent/responder.py`, `app.py`)
- Copies untouched low-entropy files to `.sentinel_backup/` and locks `./sandbox` read-only.
- Raises the live Flask dashboard alert banner, optionally sends an SMTP notification email when configured in `.env`, and executes `stop_process_by_pid` on operator click.

### Module 5: Event Log & Web Dashboard (`agent/sentinel_agent/event_store.py`, `templates/index.html`)
- Local SQLite table (`events`) recording timestamp, risk level, score, layer, process/PID, trigger reasons, features JSON, and action taken.
- Dark single-page SOC dashboard served by Flask on `http://localhost:5000` with a vanilla HTML5 `<canvas>` live risk chart, 5 demo control buttons, event table, and model metrics panel.

---

## 6. Hardware and Software Requirements

### Hardware Requirements
- **Development Environment:** Intel Core i3 / i5, 8 GB RAM, 256 GB storage.
- **Testing Environment:** Any Windows 10/11 or Linux machine or virtual machine.

### Software Requirements
- **Operating System:** Windows 10/11 or Linux
- **Language & Web Framework:** Python 3.9+, **Flask** (`app.py`), HTML5 / CSS3 / Vanilla JavaScript (`templates/index.html`)
- **Core Libraries:** `watchdog`, `psutil`, `scikit-learn`, `pandas`, `NumPy`, `joblib`, `matplotlib`, `SQLite`
- **Tooling:** VS Code, Git, `pytest`

---

## 7. Implementation Summary

1. **Single-Command Entry Point (`app.py`):** Auto-trains `models/model.pkl` via `train_model.py` if absent, seeds 24 decoy files into `./sandbox`, starts `EndpointMonitor` in a daemon thread, exposes `/api/status`, `/api/telemetry`, `/api/events`, `/api/metrics`, `/api/simulate`, `/api/normal`, `/api/kill`, `/api/restore`, `/api/reset`, and serves `templates/index.html`.
2. **ML Training Pipeline (`train_model.py`):** Generates realistic overlapping benign workloads and real sandbox simulator attack windows, evaluates on a 25% stratified holdout plus 5-fold cross-validation, and writes `models/model.pkl`, `models/metrics.json`, `models/confusion_matrix.png`, and `models/feature_importance.png`.

---

## 8. Results and Model Evaluation Metrics (`models/metrics.json`)

Evaluated on a **25% stratified holdout split** (`train = 918` windows, `test = 306` windows) and **5-fold stratified cross-validation**:

| Metric | 25% Holdout Score | 5-Fold CV (Mean +/- Std) |
| --- | --- | --- |
| **Accuracy** | `0.9837` (98.37%) | `0.9869 +/- 0.0087` |
| **Precision** | `0.9869` (98.69%) | `0.9857 +/- 0.0135` |
| **Recall** | `0.9805` (98.05%) | `0.9886 +/- 0.0097` |
| **F1 Score** | `0.9837` (98.37%) | `0.9871 +/- 0.0085` |

### Confusion Matrix (25% Holdout)

| Actual \ Predicted | Predicted Benign (0) | Predicted Ransomware (1) |
| --- | --- | --- |
| **Actual Benign (0)** | **150** (True Negative) | **2** (False Positive) |
| **Actual Ransomware (1)** | **3** (False Negative) | **151** (True Positive) |

### Random Forest Feature Importances (Gini)

| Behavioural Feature | Relative Importance |
| --- | --- |
| `extension_change_rate` | `0.4106` (41.1%) |
| `renames_per_sec` | `0.2349` (23.5%) |
| `ransom_note_count` | `0.1524` (15.2%) |
| `avg_entropy` | `0.1093` (10.9%) |
| `events_per_sec` | `0.0470` (4.7%) |
| `new_file_rate` | `0.0458` (4.6%) |

---

## 9. Expected Outcome

- Normal workstation activity produces **zero false-positive alerts** (`Low` risk).
- Simulated ransomware attacks (`.locked`/`.encrypted` renames, high entropy writes, `HOW_TO_DECRYPT.txt` ransom-note drops) trigger a **`High`** risk alert within **1–5 seconds**, displaying attributed process/PID, backing up untouched files, locking `./sandbox` read-only, supporting **Stop Suspicious Process**, and restoring every file byte-for-byte via **Restore Files**.

---

## 10. Future Scope

1. **Network Worm Detection:** Monitor outbound SMB/TCP bursts to detect network worms similar to **Code Red (2001)** and **WannaCry (2017)**.
2. **Deep Learning Sequence Models:** Explore LSTM/Transformer classifiers for slow low-volume encryption.
3. **Multi-System Fleet Telemetry:** Extend SQLite storage and REST telemetry across multiple endpoints on a LAN.

---

## 11. References

1. **WannaCry Ransomware Outbreak (2017)** — Cryptoworm exploiting SMB with rapid file encryption and ransom-note drops.
2. **Code Red Worm (2001)** — Fast-spreading network worm illustrating automated propagation patterns.
3. **NotPetya Cyberattack (2017)** — Destructive malware highlighting the need for behaviour-based early warning and clean backups.
4. Flask, Scikit-learn, Watchdog, and Psutil Documentation.
