"""ML training pipeline for the Sentinel Random Forest ransomware classifier.

Generates a labelled dataset using realistic scripted normal-activity scenarios
(slow open/edit/save bursts, software-install-like bursts, media writes) and
safe simulator attack runs (including `.locked`/`.encrypted` renames, high-entropy
XOR writes, and ransom note drops), trains a RandomForestClassifier, evaluates on
a 25% holdout set, prints all five metrics, and exports model.pkl,
model_metadata.json, and feature_importance.png.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
from typing import List, Tuple

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from sentinel_agent.entropy import compute_file_entropy
from sentinel_agent.features import FEATURE_NAMES, SlidingWindowExtractor
from sentinel_agent.simulator import init_sandbox, restore_sandbox, run_attack_simulation


def _measure_real_simulator_vectors() -> Tuple[List[List[float]], List[List[float]]]:
    """Run actual sandbox simulator windows to anchor training distributions in reality."""
    benign_samples: List[List[float]] = []
    attack_samples: List[List[float]] = []

    with tempfile.TemporaryDirectory() as tmp:
        sandbox = Path(tmp) / "sentinel_sandbox"
        init_sandbox(sandbox, sandbox, num_files=30)

        # 1. Measure real benign slow edits
        benign_ext = SlidingWindowExtractor(window_seconds=5.0)
        ts = 1000.0
        for idx, file_path in enumerate(sorted(sandbox.iterdir())[:8]):
            if not file_path.is_file() or file_path.name == ".sentinel_sandbox":
                continue
            ent = compute_file_entropy(file_path) or 4.2
            benign_ext.add_event("modified", str(file_path), entropy=ent, timestamp=ts + idx * 0.5)
            benign_samples.append(benign_ext.extract(now=ts + idx * 0.5).to_vector())

        # 2. Measure real attack simulation (.locked/.encrypted + reversible XOR + ransom notes)
        run_attack_simulation(sandbox, sandbox, delay_ms=0, max_files=20, extension_mode="mixed")
        attack_ext = SlidingWindowExtractor(window_seconds=5.0)
        ts_a = 2000.0

        for note_path in sorted(sandbox.rglob("HOW_TO_DECRYPT.txt")) + sorted(sandbox.rglob("RECOVER_FILES.txt")):
            ent = compute_file_entropy(note_path) or 4.7
            attack_ext.add_event("created", str(note_path), entropy=ent, timestamp=ts_a)
            ts_a += 0.03

        encrypted_files = sorted(sandbox.rglob("*.locked")) + sorted(sandbox.rglob("*.encrypted"))
        for idx, lf in enumerate(encrypted_files):
            ent = compute_file_entropy(lf) or 7.9
            ext = ".locked" if lf.name.endswith(".locked") else ".encrypted"
            orig = lf.with_name(lf.name[: -len(ext)])
            attack_ext.add_event("modified", str(orig), entropy=ent, timestamp=ts_a + idx * 0.12)
            attack_ext.add_event(
                "moved",
                str(orig),
                dest_path=str(lf),
                entropy=ent,
                timestamp=ts_a + idx * 0.12 + 0.02,
            )
            if idx >= 3:
                attack_samples.append(attack_ext.extract(now=ts_a + idx * 0.12 + 0.05).to_vector())

        restore_sandbox(sandbox, sandbox)

    return benign_samples, attack_samples


def generate_dataset(samples_per_class: int = 480, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Generate a diverse labelled 6-feature matrix covering normal & ransomware bursts."""
    rng = np.random.default_rng(seed)
    real_benign, real_attack = _measure_real_simulator_vectors()

    X_rows: List[List[float]] = []
    y_rows: List[int] = []

    for vec in real_benign:
        X_rows.append(vec)
        y_rows.append(0)
    for vec in real_attack:
        X_rows.append(vec)
        y_rows.append(1)

    # Normal scenario A: Slow open / edit / save office & IDE activity (45%)
    n_slow = int(samples_per_class * 0.45)
    for _ in range(n_slow):
        events_s = float(rng.uniform(0.2, 2.8))
        renames_s = float(rng.choice([0.0, 0.0, 0.2, 0.4]))
        avg_ent = float(rng.uniform(3.1, 5.4))
        new_rate = float(rng.uniform(0.0, 0.6))
        ext_rate = float(rng.choice([0.0, 0.0, 0.0, 0.2]))
        notes = 0.0
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Normal scenario B: Software-install / package-unzip / build artifact bursts (35%)
    n_install = int(samples_per_class * 0.35)
    for _ in range(n_install):
        events_s = float(rng.uniform(4.0, 18.0))
        renames_s = float(rng.uniform(0.0, 1.2))
        avg_ent = float(rng.uniform(4.2, 6.2))
        new_rate = float(rng.uniform(2.0, 10.0))
        ext_rate = float(rng.uniform(0.0, 0.6))
        notes = 0.0
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Normal scenario C: Compressed archive / media copy (20%)
    n_media = samples_per_class - n_slow - n_install
    for _ in range(n_media):
        events_s = float(rng.uniform(0.4, 3.6))
        renames_s = float(rng.uniform(0.0, 0.4))
        avg_ent = float(rng.uniform(6.8, 7.95))
        new_rate = float(rng.uniform(0.2, 2.4))
        ext_rate = 0.0
        notes = 0.0
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Attack scenario A: Classic rapid encrypt-and-rename (.locked / .encrypted) + ransom note (60%)
    n_fast_attack = int(samples_per_class * 0.60)
    for _ in range(n_fast_attack):
        renames_s = float(rng.uniform(2.2, 14.0))
        events_s = float(renames_s * rng.uniform(1.8, 2.8) + rng.uniform(0.2, 2.0))
        avg_ent = float(rng.uniform(7.1, 7.99))
        new_rate = float(rng.uniform(0.2, 1.4))
        ext_rate = float(renames_s * rng.uniform(0.85, 1.0))
        notes = float(rng.choice([1, 1, 2, 3]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    # Attack scenario B: Stealthy / throttled ransomware (25%)
    n_slow_attack = int(samples_per_class * 0.25)
    for _ in range(n_slow_attack):
        renames_s = float(rng.uniform(1.2, 3.0))
        events_s = float(renames_s * rng.uniform(1.8, 2.5))
        avg_ent = float(rng.uniform(6.9, 7.95))
        new_rate = float(rng.uniform(0.2, 0.8))
        ext_rate = float(renames_s * rng.uniform(0.8, 1.0))
        notes = float(rng.choice([0, 1, 1]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    # Attack scenario C: In-place encryption + ransom note drop (15%)
    n_create_attack = samples_per_class - n_fast_attack - n_slow_attack
    for _ in range(n_create_attack):
        new_rate = float(rng.uniform(2.5, 9.0))
        events_s = float(new_rate * rng.uniform(2.0, 3.0))
        renames_s = float(rng.uniform(0.8, 2.5))
        avg_ent = float(rng.uniform(7.35, 7.99))
        ext_rate = float(rng.uniform(1.0, 3.0))
        notes = float(rng.choice([1, 2]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    X = np.clip(np.array(X_rows, dtype=float), 0.0, None)
    y = np.array(y_rows, dtype=int)
    return X, y


def save_feature_importance_chart(importances: np.ndarray, output_path: Path) -> None:
    """Render and save a clean dark-mode feature importance bar chart."""
    order = np.argsort(importances)
    names = [FEATURE_NAMES[i] for i in order]
    vals = importances[order]

    fig, ax = plt.subplots(figsize=(8, 4.6), facecolor="#0b1120")
    ax.set_facecolor("#111827")
    bars = ax.barh(names, vals, color="#38bdf8", edgecolor="#0284c7", height=0.55)

    ax.set_title("Sentinel Random Forest — Behavioural Feature Importance", color="#f8fafc", fontsize=12, pad=12)
    ax.set_xlabel("Relative Importance (Gini)", color="#94a3b8", fontsize=10)
    ax.tick_params(colors="#cbd5e1", labelsize=10)
    for spine in ax.spines.values():
        spine.set_color("#1e293b")
    ax.grid(axis="x", linestyle="--", alpha=0.25, color="#64748b")

    for bar, val in zip(bars, vals):
        ax.text(
            val + 0.008,
            bar.get_y() + bar.get_height() / 2,
            f"{val:.3f}",
            va="center",
            color="#e2e8f0",
            fontsize=9,
        )

    ax.set_xlim(0, max(vals) * 1.18)
    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def train_and_export(output_dir: Path, version: str = "v1.0.0", samples_per_class: int = 480) -> dict:
    """Train RandomForestClassifier, evaluate on 25% holdout, and persist artifacts."""
    X, y = generate_dataset(samples_per_class=samples_per_class, seed=42)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=10,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred))
    rec = float(recall_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred)

    print("=== Sentinel ML Model Evaluation (25% Holdout) ===")
    print(f"Samples     : train={len(X_train)}, test={len(X_test)}")
    print(f"Accuracy    : {acc:.4f}")
    print(f"Precision   : {prec:.4f}")
    print(f"Recall      : {rec:.4f}")
    print(f"F1 Score    : {f1:.4f}")
    print("Confusion Matrix [rows=true (benign, attack), cols=pred]:")
    print(cm)

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": clf,
        "version": version,
        "features": FEATURE_NAMES,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    latest_path = output_dir / "model.pkl"
    versioned_path = output_dir / f"model_{version}.pkl"
    joblib.dump(artifact, latest_path)
    joblib.dump(artifact, versioned_path)

    importances = {
        name: round(float(imp), 4)
        for name, imp in zip(FEATURE_NAMES, clf.feature_importances_)
    }
    metadata = {
        "version": version,
        "algorithm": "RandomForestClassifier(n_estimators=150, max_depth=10)",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "confusion_matrix": cm.tolist(),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "features": FEATURE_NAMES,
        "feature_importances": importances,
        "trained_at": artifact["trained_at"],
    }
    (output_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    chart_path = output_dir / "feature_importance.png"
    save_feature_importance_chart(clf.feature_importances_, chart_path)
    print(f"Saved model artifacts to {output_dir.resolve()}")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description="Train Sentinel Random Forest model")
    parser.add_argument("--output-dir", default="./models", help="Directory to write model.pkl and charts")
    parser.add_argument("--version", default="v1.0.0", help="Semantic model version tag")
    parser.add_argument("--samples-per-class", type=int, default=480)
    args = parser.parse_args()

    train_and_export(Path(args.output_dir), version=args.version, samples_per_class=args.samples_per_class)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
