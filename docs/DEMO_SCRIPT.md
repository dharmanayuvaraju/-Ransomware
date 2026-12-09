# Sentinel — 60-Second Live Demo Script (Flask Edition)

**Goal:** Show zero false positives on normal activity, sub-5-second detection with process attribution and **High** risk on a simulated attack, automated containment, process termination, and byte-for-byte restoration from one screen.

---

### Setup
Run Sentinel from the repository root:
```bash
python app.py
```
Open **http://127.0.0.1:5000** in your browser. Verify the header pill shows **Monitoring**, `./sandbox` contains 24 protected dummy files, and **Current risk score** sits at **0 / Low**.

---

### 0:00 – 0:15 | Step 1: Normal Activity (Zero Alerts)
1. Click **Normal Activity**.
2. **Show:** Benign edits run inside `./sandbox`, the **Live Risk Score** canvas chart polls every 2 seconds showing low activity (`Low` below 35), and **Detections today** remains **0**.

### 0:15 – 0:35 | Step 2: Simulate Attack & Automatic Containment
1. Click **Simulate Attack**.
2. **Show within ~2–5 seconds:**
   - The risk chart spikes past **70**, the status pill flips to **Contained**, and the red alert banner appears with **High Risk** and exact trigger reasons (`HOW_TO_DECRYPT.txt` ransom-note drop, rapid `.locked`/`.encrypted` renames, high Shannon entropy).
   - **Attributed Process** identifies the child Python simulator process and its OS **PID**.
   - **Automated Containment** confirms untouched files were copied to `.sentinel_backup/` and `./sandbox` is locked read-only.
   - The **Event Log** table updates immediately with the new **High** row from `agent/.sentinel/events.db`.

### 0:35 – 0:45 | Step 3: Stop Suspicious Process
1. Click **Stop Suspicious Process** (amber button).
2. **Show:** Flask sends the PID to the guarded terminator in `process_tracker.py`, stops the simulator process immediately, and records the termination result in the Event Log.

### 0:45 – 0:60 | Step 4: Restore Files Byte-for-Byte
1. Click **Restore Files** (green button).
2. **Show:** Permissions are unlocked, fake ransom notes are deleted, all `.locked`/`.encrypted` files are decoded byte-for-byte back to their exact original contents, and status returns cleanly to **Monitoring** (`Low` risk).
3. *(Optional)* Click **Reset Demo** to wipe and regenerate 24 fresh dummy files for the next presenter.
