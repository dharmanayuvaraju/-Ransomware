"""ML training pipeline for the Sentinel Random Forest ransomware classifier.

Generates a realistic labelled dataset including noisy and overlapping benign
workloads (office edits, software installers, backup tools, ZIP archives, video
exports) alongside safe sandbox simulator attacks, evaluates on a 25% stratified
holdout PLUS 5-fold cross-validation, and exports model.pkl, metrics.json,
model_metadata.json, confusion_matrix.png, and feature_importance.png.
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
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split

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

        benign_ext = SlidingWindowExtractor(window_seconds=5.0)
        ts = 1000.0
        for idx, file_path in enumerate(sorted(sandbox.iterdir())[:8]):
            if not file_path.is_file() or file_path.name == ".sentinel_sandbox":
                continue
            ent = compute_file_entropy(file_path) or 4.2
            benign_ext.add_event("modified", str(file_path), entropy=ent, timestamp=ts + idx * 0.5)
            benign_samples.append(benign_ext.extract(now=ts + idx * 0.5).to_vector())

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


def generate_dataset(samples_per_class: int = 600, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Generate a realistic 6-feature dataset with overlapping benign & noisy attack cases."""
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

    # Benign A: Slow open / edit / save office & IDE activity (30%)
    n_slow = int(samples_per_class * 0.30)
    for _ in range(n_slow):
        events_s = float(rng.normal(1.2, 0.7))
        renames_s = float(rng.choice([0.0, 0.0, 0.2, 0.4, 0.6]))
        avg_ent = float(rng.normal(4.3, 0.75))
        new_rate = float(rng.uniform(0.0, 0.8))
        ext_rate = float(rng.choice([0.0, 0.0, 0.0, 0.2]))
        notes = float(rng.choice([0, 0, 0, 0, 0, 1]))  # occasional benign README.md save
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Benign B: Software installers / npm / pip unpack bursts (22%)
    n_install = int(samples_per_class * 0.22)
    for _ in range(n_install):
        events_s = float(rng.uniform(4.5, 22.0))
        renames_s = float(rng.uniform(0.2, 2.2))
        avg_ent = float(rng.uniform(4.5, 6.9))
        new_rate = float(rng.uniform(2.5, 12.0))
        ext_rate = float(rng.uniform(0.0, 1.4))
        notes = float(rng.choice([0, 0, 0, 1]))  # package README.md
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Benign C: Backup tools (rsync / tar / snapshot copies with .bak/.tmp renames) (18%)
    n_backup = int(samples_per_class * 0.18)
    for _ in range(n_backup):
        events_s = float(rng.uniform(3.0, 14.0))
        renames_s = float(rng.uniform(0.4, 2.4))
        avg_ent = float(rng.uniform(5.8, 7.65))
        new_rate = float(rng.uniform(1.5, 7.0))
        ext_rate = float(rng.uniform(0.2, 1.8))
        notes = 0.0
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Benign D: ZIP archive compression & Video export (high entropy overlapping attack entropy!) (30%)
    n_media = samples_per_class - n_slow - n_install - n_backup
    for _ in range(n_media):
        events_s = float(rng.uniform(1.5, 11.0))
        renames_s = float(rng.uniform(0.0, 1.8))
        avg_ent = float(rng.uniform(7.0, 7.95))
        new_rate = float(rng.uniform(0.4, 3.5))
        ext_rate = float(rng.uniform(0.0, 1.2))
        notes = 0.0
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(0)

    # Attack A: Rapid encrypt-and-rename (.locked / .encrypted) + ransom note (55%)
    n_fast_attack = int(samples_per_class * 0.55)
    for _ in range(n_fast_attack):
        renames_s = float(rng.uniform(2.2, 15.0))
        events_s = float(renames_s * rng.uniform(1.8, 2.8) + rng.uniform(0.2, 2.5))
        avg_ent = float(rng.uniform(7.0, 7.99))
        new_rate = float(rng.uniform(0.2, 1.8))
        ext_rate = float(renames_s * rng.uniform(0.8, 1.0))
        notes = float(rng.choice([1, 1, 2, 3]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    # Attack B: Stealthy / throttled ransomware overlapping benign rates (25%)
    n_slow_attack = int(samples_per_class * 0.25)
    for _ in range(n_slow_attack):
        renames_s = float(rng.uniform(1.0, 3.2))
        events_s = float(renames_s * rng.uniform(1.7, 2.6))
        avg_ent = float(rng.uniform(6.7, 7.95))
        new_rate = float(rng.uniform(0.1, 1.0))
        ext_rate = float(renames_s * rng.uniform(0.75, 1.0))
        notes = float(rng.choice([0, 0, 1, 1]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    # Attack C: In-place encryption + ransom note drop (20%)
    n_create_attack = samples_per_class - n_fast_attack - n_slow_attack
    for _ in range(n_create_attack):
        new_rate = float(rng.uniform(2.0, 9.5))
        events_s = float(new_rate * rng.uniform(1.8, 2.8))
        renames_s = float(rng.uniform(1.0, 3.2))
        avg_ent = float(rng.uniform(7.1, 7.99))
        ext_rate = float(rng.uniform(1.2, 3.2))
        notes = float(rng.choice([0, 1, 2]))
        X_rows.append([events_s, renames_s, avg_ent, new_rate, ext_rate, notes])
        y_rows.append(1)

    X = np.clip(np.array(X_rows, dtype=float), 0.0, None)
    # Add small Gaussian telemetry jitter to reflect realistic disk/sampling variance
    noise = rng.normal(0.0, [0.25, 0.12, 0.08, 0.10, 0.10, 0.0], size=X.shape)
    X = np.clip(X + noise, 0.0, None)
    X[:, 2] = np.clip(X[:, 2], 0.0, 8.0)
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


def save_confusion_matrix_chart(cm: np.ndarray, output_path: Path) -> None:
    """Render and save a dark-mode confusion matrix heatmap PNG."""
    fig, ax = plt.subplots(figsize=(5.5, 4.5), facecolor="#0b1120")
    ax.set_facecolor("#111827")
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(colors="#cbd5e1")

    labels = ["Benign (0)", "Ransomware (1)"]
    ax.set(
        xticks=[0, 1],
        yticks=[0, 1],
        xticklabels=labels,
        yticklabels=labels,
        ylabel="Actual Class",
        xlabel="Predicted Class",
    )
    ax.set_title("Confusion Matrix (25% Stratified Holdout)", color="#f8fafc", fontsize=11, pad=10)
    ax.xaxis.label.set_color("#94a3b8")
    ax.yaxis.label.set_color("#94a3b8")
    ax.tick_params(colors="#cbd5e1", labelsize=9)

    thresh = cm.max() / 2.0
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                format(int(cm[i, j]), "d"),
                ha="center",
                va="center",
                fontsize=14,
                fontweight="bold",
                color="#04101a" if cm[i, j] > thresh else "#f8fafc",
            )

    for spine in ax.spines.values():
        spine.set_color("#1e293b")

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def train_and_export(output_dir: Path, version: str = "v1.0.0", samples_per_class: int = 600) -> dict:
    """Train RandomForestClassifier, evaluate on 25% holdout + 5-fold CV, and persist artifacts."""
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

    # 5-fold Stratified Cross-Validation
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_res = cross_validate(
        clf,
        X,
        y,
        cv=cv,
        scoring=["accuracy", "precision", "recall", "f1"],
        n_jobs=-1,
    )
    cv_metrics = {
        metric: {
            "mean": round(float(np.mean(cv_res[f"test_{metric}"])), 4),
            "std": round(float(np.std(cv_res[f"test_{metric}"])), 4),
        }
        for metric in ("accuracy", "precision", "recall", "f1")
    }

    # Fit on training split & evaluate on 25% stratified holdout
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred))
    rec = float(recall_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred)

    print("=== Sentinel ML Model Evaluation (25% Stratified Holdout) ===")
    print(f"Samples     : train={len(X_train)}, test={len(X_test)}")
    print(f"Accuracy    : {acc:.4f}")
    print(f"Precision   : {prec:.4f}")
    print(f"Recall      : {rec:.4f}")
    print(f"F1 Score    : {f1:.4f}")
    print("Confusion Matrix [rows=true (benign, attack), cols=pred]:")
    print(cm)
    print("\n=== 5-Fold Stratified Cross-Validation (Mean +/- Std) ===")
    for m, stats in cv_metrics.items():
        print(f"{m.capitalize():<12}: {stats['mean']:.4f} +/- {stats['std']:.4f}")

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": clf,
        "version": version,
        "features": FEATURE_NAMES,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(artifact, output_dir / "model.pkl")
    joblib.dump(artifact, output_dir / f"model_{version}.pkl")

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
        "cv_folds": 5,
        "cv_metrics": cv_metrics,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "features": FEATURE_NAMES,
        "feature_importances": importances,
        "trained_at": artifact["trained_at"],
    }
    (output_dir / "metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    save_feature_importance_chart(clf.feature_importances_, output_dir / "feature_importance.png")
    save_confusion_matrix_chart(cm, output_dir / "confusion_matrix.png")
    print(f"Saved model artifacts to {output_dir.resolve()}")
    return metadata


def main() -> int:
    default_out = str(REPO_ROOT / "models")
    parser = argparse.ArgumentParser(description="Train Sentinel Random Forest model")
    parser.add_argument("--output-dir", default=default_out, help="Directory to write model.pkl, metrics.json, and charts")
    parser.add_argument("--version", default="v1.0.0", help="Semantic model version tag")
    parser.add_argument("--samples-per-class", type=int, default=600)
    args = parser.parse_args()

    train_and_export(Path(args.output_dir), version=args.version, samples_per_class=args.samples_per_class)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
