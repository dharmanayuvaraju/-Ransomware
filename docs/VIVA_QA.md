# Viva Questions & Answers: Ransomware Early-Warning System

**Project:** Sentinel — Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

---

### Q1. Why does traditional signature-based antivirus fail against modern ransomware?
**Answer:** Signature-based antivirus relies on known file hashes or byte patterns. Ransomware authors use polymorphism, packing, and frequent recompilation so every new sample has a different hash. By the time a signature update ships, user files are already encrypted. Sentinel instead monitors universal runtime **behaviours** (rapid renames, entropy spikes, extension changes, ransom-note drops), detecting even unseen variants.

### Q2. Why did you choose a 5-second sliding window?
**Answer:** A 5-second sliding window balances speed and statistical stability. It is short enough to raise an early-warning alert within 1–5 seconds of an attack starting (minimizing file loss and keeping Mean Time to Alert low), while being long enough to compute meaningful rates (`events_per_sec`, `renames_per_sec`, `extension_change_rate`) and smooth out single-file user saves.

### Q3. What is Shannon entropy and how does it help detect encryption?
**Answer:** Shannon entropy measures byte-level randomness on a scale from `0.0` (uniform bytes) to `8.0` bits per byte (maximally random/encrypted data). Plaintext documents (`.txt`, `.csv`, `.json`) typically measure `3.5–5.2` bits/byte, whereas encrypted or XOR-keystream payloads measure `7.5–7.99` bits/byte. A sudden surge in average entropy across modified files is a strong indicator of encryption.

### Q4. How do you avoid false positives when users install software or copy compressed ZIP/media files?
**Answer:** Two mechanisms prevent false positives:
1. **Multi-feature correlation:** Compressed ZIP/PNG files have high entropy (`~7.5`), but they do **not** exhibit rapid mass extension mutations (`extension_change_rate`) or ransom-note drops (`ransom_note_count`). Software installers have high `events_per_sec` and `new_file_rate`, but normal entropy (`4.2–6.2`) and zero `.locked` renames.
2. **Training dataset diversity:** `train_model.py` explicitly models slow edits, software-install bursts, and compressed media copies as negative (`benign = 0`) samples, achieving `0` false positives (`Precision = 1.0000`) on the 25% holdout test set.

### Q5. Why combine Layer 1 deterministic rules with a Layer 2 Random Forest classifier?
**Answer:** Layer 1 rules act as an instant deterministic safety net—for example, immediately raising a warning the moment a ransom note (`HOW_TO_DECRYPT`, `RECOVER_FILES`, `DECRYPT_INSTRUCTIONS`) appears or when rename-rate and entropy both cross hard thresholds—even before ML scoring or if `model.pkl` is unavailable. Layer 2 (`RandomForestClassifier`) captures non-linear combinations across all 6 behavioural features to catch throttled or subtle attacks that stay just below static thresholds.

### Q6. How does process tracking (`psutil`) and one-click process stop work?
**Answer:** When `watchdog` detects a file event, `ProcessTracker` inspects active OS processes via `psutil` (`open_files()`, command-line correlation, and `io_counters()` write-byte deltas) to identify the responsible `process_name` and `PID`. That attribution is included in the telemetry payload, alert popup, and incident drawer. When an operator clicks **Stop Process**, the server queues a `stop_process` `AgentCommand`, which the endpoint agent executes within ~1 second using `psutil.Process(pid).terminate()` / `.kill()`, confirms process exit, and logs the confirmation back to the incident audit trail.

### Q7. How do you guarantee your simulator is completely safe for demos?
**Answer:** The simulator contains a hard-coded path guard (`assert_safe_sandbox_path`) that rejects filesystem roots, user home directories, OS system directories, paths outside the configured sandbox root, and any directory missing the `.sentinel_sandbox` marker file. Instead of irreversible cryptography, it uses a deterministic reversible SHA-256-counter XOR transform (`SENTINEL_SIM_XOR_V1:`), so `restore_sandbox` unlocks read-only permissions, strips `.locked`/`.encrypted`, removes tagged fake ransom notes, and restores every original file byte-for-byte.

### Q8. Explain the five ML metrics your training pipeline reports.
**Answer:**
- **Accuracy (`1.0000`):** Overall fraction of correctly classified 5-second windows (`246 / 246` on the 25% holdout).
- **Precision (`1.0000`):** Fraction of predicted ransomware windows that were true attacks (measures false-alarm control).
- **Recall (`1.0000`):** Fraction of actual ransomware windows caught by the model (measures missed-attack prevention).
- **F1 Score (`1.0000`):** Harmonic mean of precision and recall.
- **Confusion Matrix (`[[122, 0], [0, 124]]`):** Exact breakdown of True Negatives (`122`), False Positives (`0`), False Negatives (`0`), and True Positives (`124`).

### Q9. How does Sentinel isolate multiple organizations in the cloud backend?
**Answer:** Every tenant resource (`Agent`, `EnrollmentKey`, `Incident`, `TelemetrySample`, `AgentCommand`, `NotificationSetting`) carries an `organization_id` foreign key. Every authenticated endpoint verifies `OrganizationMembership` for the requested `X-Organization-ID` header (returning `403 Forbidden` on cross-tenant access), enforces tenant RBAC (`owner`, `admin`, `analyst`), and restricts WebSocket broadcasts to rooms scoped by `organization_id`.

### Q10. What are the main future enhancements planned for Sentinel?
**Answer:** Extending behavioural analysis to detect self-propagating network worms (such as **Code Red (2001)** and **WannaCry (2017)** SMB scanning), adopting deep-learning sequence models for ultra-slow attacks, and scaling multi-system central policy orchestration across enterprise fleets.
