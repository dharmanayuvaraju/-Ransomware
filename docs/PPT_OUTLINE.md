# Presentation Deck Outline (PPT): Sentinel — Ransomware Early-Warning System

**Project Title:** Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

---

### Slide 1: Title Slide
- **Title:** Sentinel — Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning
- **Subtitle:** Real-Time Endpoint Behavioural Telemetry, Two-Layer ML Detection & Automated Containment
- **Keywords:** Ransomware • Cyber Security • Behaviour Analysis • Entropy • Random Forest • Watchdog • Python

### Slide 2: Problem Statement & Abstract
- Ransomware encrypts critical files in seconds using polymorphic binaries that evade signature databases.
- **Core Idea:** Detect the *behaviour* of encryption (rapid renames, high Shannon entropy, extension changes, ransom-note drops) in 5-second sliding windows and contain the process immediately.

### Slide 3: Existing System & Disadvantages
- **Signature-based AV misses new ransomware** (zero-day & repacked payloads).
- **Detection too late** — alerts fire only after mass encryption completes.
- **No one-click stop option** to terminate the offending PID mid-attack.
- **No clear forensic log** linking process, files, entropy, and containment.
- **Commercial EDR tools are costly** for SMBs and labs.

### Slide 4: Proposed System & Advantages
- **Early warning while attack is happening** (`MTTA < 5 seconds`).
- **Two-layer detection:** Deterministic Rules + Random Forest ML (`model.pkl`).
- **Clear Risk Levels:** Every window scored as **Low**, **Medium**, or **High**.
- **Active Protection:** `psutil` process attribution + **One-Click Stop (kill PID)** + read-only folder lock + clean backup.
- **Safe Demo Mode:** Hard-guarded sandbox simulator with reversible XOR encoding.

### Slide 5: System Architecture Diagram
- Endpoint Agent (`watchdog` + `psutil` + 5s Sliding Window + Two-Layer Engine + Responder)
- Cloud Server (`FastAPI` + `PostgreSQL/SQLite` + WebSocket + Email/Telegram Alerts + `train_model.py`)
- Multi-Tenant React SOC Dashboard

### Slide 6: System Modules (5 Core Modules)
1. **File Activity Monitoring:** `watchdog` filesystem observer + `psutil` process/PID tracker.
2. **Behaviour Analysis:** 5-second sliding window extracting 6 features + Shannon entropy.
3. **Detection Engine:** Layer 1 Rules (including ransom-note rule) + Layer 2 Random Forest.
4. **Alert & Protection:** Live SOC popup, Email/Telegram alerts, folder lock, clean backup, one-click PID stop.
5. **Event Log & Dashboard:** Multi-tenant incident timeline, CSV export, risk gauge, model metrics page.

### Slide 7: Hardware & Software Requirements
- **Development:** Intel i3/i5, 8 GB RAM, 256 GB storage.
- **Testing:** Any Windows 10/11 or Linux machine or VM.
- **Software Stack:** Python 3, `watchdog`, `psutil`, `scikit-learn`, `pandas`, `NumPy`, `FastAPI`, `SQLAlchemy` (`SQLite`/`PostgreSQL`), `React` + `Chart.js`, VS Code, Git, Docker Compose.

### Slide 8: Behavioural Features & Two-Layer Logic
- 6 Features: `events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, `ransom_note_count`.
- Ransom-note rule catches `README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES` immediately.
- Risk classification: **Low** / **Medium** / **High**.

### Slide 9: ML Training Results & Metrics
- Dataset: Scripted normal scenarios + real sandbox simulator runs (25% stratified holdout: `738` train / `246` test).
- **Accuracy:** `100.0%` | **Precision:** `100.0%` | **Recall:** `100.0%` | **F1 Score:** `100.0%`
- **Confusion Matrix:** `[[122, 0], [0, 124]]` (0 false positives, 0 false negatives).
- Top features: `extension_change_rate` (38.3%), `renames_per_sec` (28.1%), `ransom_note_count` (21.6%).

### Slide 10: Live Demo Workflow (Safe Sandbox)
1. Run 2-minute benign office activity → **0 alerts (`Low` risk)**.
2. Trigger safe XOR attack (`HOW_TO_DECRYPT.txt` + `.locked`/`.encrypted` renames) → **Alert popup in < 5s** showing process name, PID, and **High Risk**.
3. Click **Stop Process** → PID terminated & logged; folder locked; clean files backed up.
4. Run `restore` → Sandbox restored byte-for-byte.

### Slide 11: Expected Outcome & Future Scope
- **Expected Outcome:** Sub-5-second early warning with zero false positives on normal workloads.
- **Future Scope:** Network worm detection (**Code Red** style SMB/TCP bursts), Deep Learning temporal models, enterprise-wide central multi-system orchestration.

### Slide 12: References
- **WannaCry (2017)** • **Code Red (2001)** • **NotPetya (2017)**
- Scikit-learn, Watchdog, Psutil, FastAPI Documentation
