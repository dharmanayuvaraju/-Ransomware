# Viva Questions & Answers: Ransomware Early-Warning System

**Project:** Sentinel — Ransomware Early-Warning System Using Behaviour Analysis and Machine Learning

---

### Q1. Why did you choose Random Forest for ransomware detection?
**Answer:** Random Forest is an ensemble of decision trees trained with bootstrap aggregation and random feature subsampling, which makes it well-suited for tabular behavioural telemetry (`events_per_sec`, `renames_per_sec`, `avg_entropy`, `new_file_rate`, `extension_change_rate`, `ransom_note_count`):
1. **Captures non-linear feature interactions** (e.g., high entropy alone is normal for a ZIP file, whereas high entropy *combined with* rapid extension changes indicates encryption).
2. **Low inference latency & lightweight deployment** — scoring a single 5-second window takes sub-millisecond CPU time without requiring a GPU.
3. **Interpretable feature importances** — Gini importances clearly explain to analysts *why* the model flagged a burst, unlike opaque black-box models.
4. **Robust to noisy/overlapping benign bursts** (software installers, backups, video exports), achieving `98.37%` holdout accuracy and `98.69% ± 0.87%` across 5-fold cross-validation.

### Q2. How does Shannon entropy detect file encryption?
**Answer:** Shannon entropy measures byte distribution randomness on a scale from `0.0` (completely uniform bytes) to `8.0` bits per byte (uniformly random encrypted or compressed data):
$$H(X) = -\sum_{i=0}^{255} p_i \log_2 p_i$$
Plaintext files (`.txt`, `.csv`, `.json`, `.md`) exhibit structured byte frequencies with entropy around `3.5–5.2` bits/byte. When ransomware (or our reversible XOR keystream simulator) encrypts a file, byte frequencies flatten across `0–255`, causing Shannon entropy to spike sharply to `7.5–7.99` bits/byte. Measuring average entropy over modified/renamed files inside each 5-second window detects encryption immediately.

### Q3. Why combine Rule-Based Checks with Machine Learning (Rules + ML)?
**Answer:** Combining Layer 1 deterministic rules with Layer 2 Random Forest ML provides defense-in-depth:
1. **Zero-delay deterministic safety net:** Layer 1 immediately raises a warning when unmistakable indicators appear—such as ransom-note drops (`HOW_TO_DECRYPT`, `RECOVER_FILES`, `DECRYPT_INSTRUCTIONS`) or extreme rename-rate + entropy spikes—even if `model.pkl` is unavailable or before enough burst events accumulate.
2. **Catching stealthy/throttled variants:** Layer 2 Random Forest detects slower or unusual combinations across all 6 features that fall slightly below hard rule thresholds.
3. **Explainability:** Rule reasons tell the operator the exact heuristic that fired, while ML probability quantifies statistical confidence.

### Q4. What are the limitations of the current system?
**Answer:**
1. **Synthetic & sandbox-simulated training data:** The Random Forest model is trained on a combination of real sandbox simulator measurements and synthetic distributions modelling overlapping benign tasks (ZIP, video export, backups, installers). Production deployment requires retraining on real organizational telemetry baselines.
2. **User-space filesystem monitoring (`watchdog`):** Watching very large directory trees or high-throughput servers at user space can experience slight OS event-queue lag compared to kernel-level minifilter drivers.
3. **Encrypted/compressed benign edge cases:** Heavily multi-threaded archive tools that both compress and rename thousands of files concurrently can occasionally sit near the decision boundary, which is why the system provides `Low`/`Medium`/`High` risk scoring and human-in-the-loop controls (`Ignore`, `Backup Now`, `Stop Process`).

### Q5. Why does traditional signature-based antivirus fail against modern ransomware?
**Answer:** Signature AV depends on known file hashes or static byte sequences. Polymorphic, packed, or newly compiled ransomware variants change their hashes on every build, allowing them to bypass signature databases until after files are already encrypted. Behaviour analysis detects the universal act of mass encryption instead.

### Q6. How does process tracking (`psutil`) and one-click process stop work?
**Answer:** `ProcessTracker` inspects active OS processes via `psutil` (`open_files()`, command-line correlation, and `io_counters()` write-byte deltas) to map filesystem activity to `process_name` and `PID`. Both the local Tkinter alert popup and the web SOC Incident Drawer expose a **Stop Process** button that runs `stop_process_by_pid` (`terminate()` -> `kill()` with OS-critical PID guards) and records confirmation in both `agent/.sentinel/events.db` and the cloud incident log.

### Q7. How do you guarantee the simulator is safe for live demos?
**Answer:** `assert_safe_sandbox_path` enforces hard-coded checks refusing filesystem roots, home directories, OS directories, paths outside the sandbox root, and directories missing `.sentinel_sandbox`. Encryption uses a reversible SHA-256-counter XOR transform (`SENTINEL_SIM_XOR_V1:`), so `restore_sandbox` restores every original file with an identical SHA-256 hash.

### Q8. What future enhancements are planned?
**Answer:** Extending behavioural telemetry to detect self-propagating network worms (such as **Code Red (2001)** and **WannaCry (2017)** SMB bursts), exploring deep learning sequence models, and scaling multi-system central policy orchestration.
