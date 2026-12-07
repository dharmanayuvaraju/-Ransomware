# Project Report Outline: Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

**Product Implementation:** Sentinel — Ransomware Early-Warning Platform

---

## 1. Abstract

Ransomware attacks encrypt user and enterprise files at high speed before traditional signature-based antivirus tools can identify newly compiled or polymorphic variants. This project presents **Sentinel**, a **Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning** that detects malicious file-encryption activity in real time while an attack is still unfolding. A cross-platform Python endpoint agent monitors protected directories via `watchdog`, attributes filesystem mutations to active OS processes and PIDs using `psutil`, and extracts six behavioural features across sliding 5-second windows: events per second, renames per second, average Shannon entropy of modified content, new-file creation rate, extension-change rate, and ransom-note drop count (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`). Each window is scored by a two-layer detection engine—deterministic rules followed by a scikit-learn `RandomForestClassifier`—producing an actionable **Low / Medium / High** risk level. On detection, the agent automatically backs up untouched files and locks the protected folder read-only, while streaming live telemetry to a multi-tenant FastAPI + PostgreSQL/SQLite cloud server and React SOC dashboard where operators receive instant alerts (WebSocket popup, Email, Telegram) and can terminate the responsible process with a single click. A built-in, sandbox-guarded safe simulator enables reversible live demonstrations without real malware.

**Keywords:** ransomware, cyber security, early warning, behaviour analysis, file monitoring, entropy, machine learning, Random Forest, watchdog, Python

---

## 2. Objectives

1. Monitor protected directories in real time across Windows and Linux endpoints without requiring specialized kernel drivers.
2. Quantify ransomware-like behaviour over sliding 5-second windows using file-event rates, extension mutation rates, Shannon entropy, ransom-note drops, and `psutil` process attribution.
3. Combine fast deterministic rules with a trained Random Forest classifier to detect attacks early with minimal false positives during normal office or software-installation activity.
4. Classify every activity window into clear **Low**, **Medium**, or **High** risk levels.
5. Provide automated local containment (read-only folder lock + clean-file backup) alongside **one-click process termination** by PID from the alert popup and incident dashboard.
6. Maintain a centralized, searchable, exportable incident and event log with multi-tenant isolation, live WebSocket alerts, and Email/Telegram notifications.
7. Ship a strictly sandboxed, reversible attack simulator for safe live demonstration and model validation.

---

## 3. Existing System and Disadvantages

Traditional endpoint protection relies heavily on static file hashes, YARA signatures, or manual post-incident recovery.

| Limitation | Impact on Organizations |
| --- | --- |
| **Signature-based antivirus misses new ransomware** | Zero-day, packed, or recompiled ransomware variants bypass hash and signature databases. |
| **Detection occurs too late** | Static scanners often trigger only after thousands of documents have already been encrypted and renamed. |
| **No immediate process stop option** | Alerts lack real-time PID attribution or one-click process termination controls to halt an active encryptor mid-run. |
| **No clear forensic event log** | Operators lack a unified timeline showing which process touched which files, entropy spikes, and actions taken. |
| **Paid enterprise EDR tools are costly** | Commercial endpoint detection and response suites carry prohibitive per-seat licensing costs for small teams and academic labs. |

---

## 4. Proposed System and Advantages

Sentinel replaces static signature matching with continuous behavioural telemetry and automated containment.

| Advantage | How Sentinel Delivers It |
| --- | --- |
| **Early warning while attack is happening** | 5-second sliding windows catch encryption bursts within seconds of start (`MTTA < 5s`). |
| **Behaviour-based detection** | Detects rapid renames, `.locked`/`.encrypted` extension changes, high Shannon entropy, and ransom note drops regardless of binary signature. |
| **Clear Low / Medium / High risk levels** | Every telemetry window, live gauge, alert popup, and incident row displays an unambiguous risk classification. |
| **One-click stop + automated backups** | Identifies the offending `process_name` + `PID` via `psutil`, allows one-click process kill from the SOC UI, locks folders read-only, and backs up untouched files. |
| **Safe, reversible live demo** | Built-in simulator uses reversible SHA-256-counter XOR encoding and a hard-coded sandbox path guard. |
| **Low cost & open-source** | Built entirely on open-source Python, scikit-learn, FastAPI, React, and PostgreSQL/SQLite. |

---

## 5. System Architecture & Modules

### Module 1: File Activity Monitoring (`agent/sentinel_agent/watcher.py`, `process_tracker.py`)
- Uses `watchdog` (`Observer`) to capture `created`, `modified`, `moved`, and `deleted` events recursively.
- Uses `psutil` (`open_files`, `cmdline`, and `io_counters` write-byte deltas) to map file events to the originating process name and PID.

### Module 2: Behaviour Analysis (`agent/sentinel_agent/features.py`, `entropy.py`)
- Computes Shannon entropy $H(X) = -\sum p_i \log_2 p_i$ (bits/byte, `0.0–8.0`) on modified/renamed file payloads.
- Aggregates 6 features per 5-second sliding window: `events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, and `ransom_note_count`.

### Module 3: Two-Layer Detection (`agent/sentinel_agent/detector.py`, `server/train_model.py`)
- **Layer 1 (Rules):** Immediate trigger on ransom note creation (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`), or rapid rename + high entropy thresholds.
- **Layer 2 (ML):** Trained `RandomForestClassifier` (`model.pkl`) synced centrally from `/api/v1/models/{version}/download`.
- Outputs `is_ransomware`, `risk_level` (`Low` / `Medium` / `High`), `risk_score` (`0–100`), and `detection_layer` (`rule` / `ml` / `both`).

### Module 4: Alert and Protection (`agent/sentinel_agent/responder.py`, `server/sentinel_server/services/alerting.py`)
- Locally copies untouched low-entropy files to `.sentinel_backup` and applies read-only permissions to the watched folder.
- Streams incident telemetry to the cloud server, fires real-time WebSocket alert popups, dispatches Email (SMTP) and Telegram alerts, and executes one-click `stop_process` commands by PID.

### Module 5: Event Log and SOC Dashboard (`server/` + `dashboard/`)
- Multi-tenant FastAPI + PostgreSQL/SQLite backend storing organizations, RBAC users, enrolled agents, telemetry windows, incidents, and command audit logs.
- Dark SOC React dashboard featuring Fleet Overview, Risk Gauge, Live Alert Popup, Incident Timeline with Forensic Drawer, CSV Export, ML Model Metrics page, and Guided Safe Demo.

---

## 6. Hardware and Software Requirements

### Hardware Requirements
- **Development Environment:** Intel Core i3 / i5 (or equivalent x86_64/ARM64 CPU), 8 GB RAM, 256 GB storage.
- **Testing / Deployment Environment:** Any Windows 10/11 or Linux machine or virtual machine (supports Docker Compose or native Python + Node execution).

### Software Requirements
- **Operating System:** Windows 10/11 or Linux (Ubuntu / Debian / Alpine)
- **Language & Runtime:** Python 3.9+ (Endpoint Agent & FastAPI Cloud Server), Node.js 20+ (React Dashboard build)
- **Core Libraries:** `watchdog`, `psutil`, `scikit-learn`, `pandas`, `NumPy`, `joblib`, `matplotlib`, `FastAPI`, `SQLAlchemy` (with `SQLite` for lightweight/test mode and `PostgreSQL` for production), `React` + `Chart.js` (also compatible with lightweight `Tkinter`/`Flask` frontends)
- **Developer Tooling:** VS Code, Git, Docker / Docker Compose, `pytest`

---

## 7. Implementation Summary

1. **Endpoint Agent (`agent/sentinel_agent/`):** Modular CLI (`init-sandbox`, `enroll`, `run`, `simulate`, `restore`) running without administrator privileges in sandbox mode.
2. **ML Training Pipeline (`server/train_model.py`):** Generates realistic normal scenarios (slow edits, software-install bursts, media copies) alongside actual sandbox simulator attack windows, trains a 150-tree `RandomForestClassifier`, evaluates on a 25% stratified holdout, and exports `model.pkl`, `model_metadata.json`, and `feature_importance.png`.
3. **Cloud Server (`server/sentinel_server/`):** Multi-tenant `/api/v1` REST API with bcrypt + JWT auth, org RBAC (`owner`, `admin`, `analyst`), sliding-window rate limiting, WebSocket rooms, and remote `AgentCommand` execution.

---

## 8. Results and Model Evaluation Metrics

Evaluated on a **25% stratified holdout split** (`train = 918` windows, `test = 306` windows) and **5-fold stratified cross-validation** generated by `server/train_model.py` (including overlapping benign workloads: office edits, software installers, backup tools, ZIP archives, and video exports):

| Metric | 25% Holdout Score | 5-Fold CV (Mean ± Std) |
| --- | --- | --- |
| **Accuracy** | `0.9837` (98.37%) | `0.9869 ± 0.0087` |
| **Precision** | `0.9869` (98.69%) | `0.9857 ± 0.0135` |
| **Recall** | `0.9805` (98.05%) | `0.9886 ± 0.0097` |
| **F1 Score** | `0.9837` (98.37%) | `0.9871 ± 0.0085` |

### Confusion Matrix (25% Holdout)

| Actual \ Predicted | Predicted Benign (0) | Predicted Ransomware (1) |
| --- | --- | --- |
| **Actual Benign (0)** | **150** (True Negative) | **2** (False Positive) |
| **Actual Ransomware (1)** | **3** (False Negative) | **151** (True Positive) |

### Random Forest Feature Importances (Gini)

| Behavioural Feature | Relative Importance |
| --- | --- |
| `extension_change_rate` | `0.3831` (38.3%) |
| `renames_per_sec` | `0.2813` (28.1%) |
| `ransom_note_count` | `0.2160` (21.6%) |
| `avg_entropy` | `0.0772` (7.7%) |
| `events_per_sec` | `0.0362` (3.6%) |
| `new_file_rate` | `0.0062` (0.6%) |

---

## 9. Expected Outcome

- Normal workstation workflows (document editing, software installation bursts) produce **zero false-positive alerts** (`Low` risk).
- Simulated ransomware attacks (`.locked`/`.encrypted` mass renames, high-entropy writes, ransom note drops) trigger a **`High` risk** early-warning alert within **~1–5 seconds**, displaying the responsible process name and PID, backing up untouched files, locking the folder read-only, and allowing **one-click process termination** and **exact sandbox restoration**.

---

## 10. Future Scope

1. **Network Worm Detection:** Extend behavioural telemetry to outbound SMB/TCP scan bursts to detect self-propagating network worms similar to **Code Red (2001)** and **WannaCry (2017)**.
2. **Deep Learning Sequence Models:** Incorporate LSTM / Transformer sequence classifiers over raw temporal I/O streams to detect ultra-slow, low-and-steady ransomware.
3. **Enterprise Fleet Scaling:** Expand central dashboard policy orchestration for automated network quarantine across hundreds of heterogeneous Windows/Linux endpoints.

---

## 11. References

1. **WannaCry Ransomware Outbreak (2017)** — Cryptoworm leveraging EternalBlue (SMB) with rapid file encryption and `@WanaDecryptor@` / ransom-note drops.
2. **Code Red Worm (2001)** — Fast-spreading memory-resident network worm illustrating high-velocity automated propagation patterns.
3. **NotPetya Cyberattack (2017)** — Destructive wiper/ransomware hybrid demonstrating the necessity of behaviour-based early warning and offline-safe backups over signature AV.
4. Scikit-learn Random Forest Documentation; Python `watchdog` & `psutil` libraries.
