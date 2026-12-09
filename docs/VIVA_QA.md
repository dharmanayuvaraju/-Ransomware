# Viva Questions & Answers: Sentinel Ransomware Early-Warning System

**Project:** Sentinel — Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning  
**Tech Stack:** Python, Flask, watchdog, psutil, scikit-learn (Random Forest), SQLite, HTML/CSS/Vanilla JS

---

### Q1. Why Flask?
**Answer:** Flask is a lightweight, zero-boilerplate Python web framework that runs the dashboard, REST JSON API (`app.py`), and background filesystem monitor thread inside a single process on `http://localhost:5000`. Unlike heavier multi-service architectures with separate build toolchains or Node servers, Flask serves a single offline HTML/CSS/JS dashboard (`templates/index.html`), starts with one command (`python app.py`), and requires no extra setup during a live viva or fresh-machine demonstration.

### Q2. How does the ML model work?
**Answer:** The detection pipeline extracts 6 behavioural features from every 5-second sliding window of file activity (`events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, `ransom_note_count`). First, `train_model.py` builds a balanced dataset combining real sandbox simulator bursts with realistic overlapping benign tasks (office edits, installers, backups, ZIP archives, video exports), fits a 150-tree `RandomForestClassifier`, and saves `models/model.pkl` and `models/metrics.json`. At runtime, `TwoLayerDetector` runs deterministic Layer 1 heuristics first and then computes Layer 2 ransomware probability (`0.0–1.0`), mapping the combined score (`0–100`) to **Low** (`<35`), **Medium** (`35–69`), or **High** (`70+`) risk. According to `models/metrics.json`, holdout accuracy is `98.37%` (`98.69% +/- 0.87%` across 5-fold cross-validation).

### Q3. How do you test it safely without real malware?
**Answer:** The built-in safe simulator (`agent/sentinel_agent/simulator.py`) enforces `assert_safe_sandbox_path()`, which hard-checks that the target path resolves strictly inside `./sandbox`, is not a system or home directory, and contains `.sentinel_sandbox`. Instead of real encryption, the simulator rewrites dummy files using a reversible SHA-256-counter XOR transform (`SENTINEL_SIM_XOR_V1:`) that produces high Shannon entropy (~7.9 bits/byte), renames them to `.locked`/`.encrypted`, and drops harmless fake ransom notes (`HOW_TO_DECRYPT.txt`). Clicking **Restore Files** reverses the XOR keystream and restores every original file byte-for-byte.

### Q4. Why did you choose Random Forest over other algorithms?
**Answer:**
1. **Captures non-linear interactions:** High entropy alone happens during ZIP compression, whereas high entropy combined with rapid extension mutations indicates encryption.
2. **Fast CPU inference:** Scoring one 5-second window takes under a millisecond with no GPU required.
3. **Explainable importances:** Analysts and examiners can inspect the exact Gini feature importances saved in `models/metrics.json` and `models/feature_importance.png`.

### Q5. How does Shannon entropy detect file encryption?
**Answer:** Shannon entropy measures randomness in byte frequency from `0.0` (uniform bytes) to `8.0` bits/byte (uniformly random encrypted data):
$$H(X) = -\sum_{i=0}^{255} p_i \log_2 p_i$$
Plaintext files (`.txt`, `.csv`, `.json`, `.md`) typically measure `3.5–5.2` bits/byte. Encrypted or XOR-transformed files flatten byte distributions toward `7.5–7.99` bits/byte, creating an immediate behavioural signal.

### Q6. Why combine Rule-Based Checks with Machine Learning (Rules + ML)?
**Answer:** Layer 1 rules act as an instant deterministic safety net when unmistakable indicators appear—such as ransom-note drops (`README`, `HOW_TO_DECRYPT`, `DECRYPT_INSTRUCTIONS`, `RECOVER_FILES`) or extreme rename + entropy spikes—while Layer 2 Random Forest catches subtler, throttled combinations across all 6 features.

### Q7. How does process tracking (`psutil`) and Stop Suspicious Process work?
**Answer:** `ProcessTracker` inspects active OS processes via `psutil` (`open_files()`, `cmdline`, and `io_counters()` write-byte deltas) to identify the offending process name and PID. Clicking **Stop Suspicious Process** calls `POST /api/kill`, which invokes guarded `stop_process_by_pid` (`terminate()` -> `kill()` with OS-critical PID protection) and logs the action in SQLite (`agent/.sentinel/events.db`).

### Q8. What are the limitations and future enhancements?
**Answer:**
- **Limitations:** Trained on sandbox-simulated attacks and synthetic noisy distributions rather than wild ransomware captures; runs in user space via `watchdog` rather than a kernel minifilter driver.
- **Future Scope:** Network worm propagation detection (inspired by **Code Red (2001)** and **WannaCry (2017)** SMB bursts), deep learning sequence models, and multi-machine fleet monitoring.
