# Presentation Deck Outline (PPT): Sentinel — Ransomware Early-Warning System

**Project Title:** Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

---

### Slide 1: Title Slide
- **Title:** Sentinel — Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning
- **Subtitle:** Real-Time File Monitoring, Two-Layer ML Detection & Automated Containment
- **Keywords:** Ransomware • Cyber Security • Behaviour Analysis • Entropy • Random Forest • Watchdog • Python • Flask

### Slide 2: Problem Statement & Abstract
- Modern ransomware encrypts user files within seconds using polymorphic binaries that evade signature databases.
- **Core Idea:** Detect the *behaviour* of encryption (rapid renames, high Shannon entropy, extension changes, ransom-note drops) in 5-second sliding windows and contain it immediately.

### Slide 3: Existing System & Disadvantages
- **Signature-based AV misses new ransomware** (zero-day & repacked binaries).
- **Detection too late** — alerts often fire only after encryption completes.
- **No immediate stop option** to terminate the offending PID mid-attack.
- **No clear forensic log** linking process, features, and containment actions.
- **Commercial EDR tools are costly** for SMBs and academic labs.

### Slide 4: Proposed System & Advantages
- **Early warning while attack is happening** (sub-5-second sliding window detection).
- **Two-layer detection:** Deterministic Rules + Random Forest ML (`models/model.pkl`).
- **Clear 3-Tier Risk Levels:** **Low** (`0–34`), **Medium** (`35–69`), **High** (`70–100`).
- **Active Protection:** `psutil` PID attribution + **Stop Suspicious Process** + read-only folder lock + clean backup.
- **Simple Single-Process Flask Stack:** `python app.py`, zero external frontend build tools.

### Slide 5: System Architecture
- **Protected Sandbox (`./sandbox`):** Watched continuously by `watchdog` + `psutil`.
- **Two-Layer Detection (`sentinel_agent`):** 5s Sliding Window -> Rules + Random Forest.
- **Web Application (`app.py` + `templates/index.html`):** Flask backend, SQLite EventStore (`events.db`), offline dark SOC dashboard with live canvas risk chart.

### Slide 6: System Modules (5 Core Modules)
1. **File Activity Monitoring:** `watchdog` recursive observer + `psutil` process/PID tracker.
2. **Behaviour Analysis:** 5-second sliding window extracting 6 features + Shannon entropy.
3. **Detection Engine:** Layer 1 Rules (including ransom-note rule) + Layer 2 Random Forest.
4. **Alert & Protection:** Live SOC alert banner, optional SMTP email, folder lock, clean backup, one-click PID stop.
5. **Event Log & Dashboard:** SQLite event table, live canvas telemetry chart, model metrics panel.

### Slide 7: Hardware & Software Requirements
- **Development:** Intel Core i3/i5, 8 GB RAM, 256 GB storage.
- **Testing:** Any Windows 10/11 or Linux machine or VM.
- **Software Stack:** Python 3.9+, Flask, `watchdog`, `psutil`, `scikit-learn`, `pandas`, `NumPy`, `joblib`, `matplotlib`, `SQLite`, HTML/CSS/Vanilla JS, VS Code, Git.

### Slide 8: Behavioural Features & Two-Layer Logic
- 6 Features: `events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, `ransom_note_count`.
- Ransom-note rule catches `README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES` immediately.
- Strict 3-tier risk scale: **Low** (`<35`) / **Medium** (`35–69`) / **High** (`70+`).

### Slide 9: ML Training Results (`models/metrics.json`)
- Dataset: Real sandbox simulator bursts + overlapping benign scenarios (office, installers, backups, ZIP, video export; `918` train / `306` test).
- **25% Holdout:** Accuracy `98.37%` | Precision `98.69%` | Recall `98.05%` | F1 `98.37%`
- **5-Fold CV:** Accuracy `98.69% +/- 0.87%` | F1 `98.71% +/- 0.85%`
- **Confusion Matrix:** `[[150, 2], [3, 151]]` (exported to `models/confusion_matrix.png`).

### Slide 10: Live Demo Workflow (Safe Sandbox)
1. Run `python app.py` and open `http://127.0.0.1:5000`.
2. Click **Normal Activity** -> `Low` risk (`<35`), **0 alerts**.
3. Click **Simulate Attack** -> `High` risk alert banner (`70+`) with process/PID, clean backup, and read-only lock.
4. Click **Stop Suspicious Process** -> terminates simulator PID.
5. Click **Restore Files** -> exact byte-for-byte recovery, status back to **Monitoring**.

### Slide 11: Expected Outcome & Future Scope
- **Expected Outcome:** Sub-5-second early warning with zero false positives on normal workloads.
- **Future Scope:** Network worm detection (**Code Red** style SMB/TCP bursts), Deep Learning temporal models, enterprise multi-system deployment.

### Slide 12: References
- **WannaCry (2017)** • **Code Red (2001)** • **NotPetya (2017)**
- Flask, Scikit-learn, Watchdog, and Psutil Documentation
