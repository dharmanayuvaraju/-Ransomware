"""Tests for the two-layer (rule + Random Forest) detection engine."""

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from sentinel_agent.detector import TwoLayerDetector
from sentinel_agent.features import SlidingWindowExtractor, WindowFeatures


def _train_tiny_rf(model_path):
    rng = np.random.default_rng(42)
    benign = rng.normal(
        loc=[1.0, 0.1, 4.2, 0.2, 0.0, 0.0],
        scale=[0.5, 0.1, 0.6, 0.15, 0.05, 0.01],
        size=(80, 6),
    )
    attack = rng.normal(
        loc=[10.0, 5.0, 7.8, 0.5, 5.0, 1.5],
        scale=[2.0, 1.0, 0.2, 0.3, 1.0, 0.5],
        size=(80, 6),
    )
    X = np.clip(np.vstack([benign, attack]), 0.0, None)
    y = np.array([0] * 80 + [1] * 80)
    clf = RandomForestClassifier(n_estimators=20, random_state=42).fit(X, y)
    joblib.dump({"model": clf, "version": "vtest"}, model_path)


def test_benign_window_not_flagged_and_low_risk(tmp_path):
    model_path = tmp_path / "model.pkl"
    _train_tiny_rf(model_path)
    detector = TwoLayerDetector(model_path=model_path)

    benign = WindowFeatures(
        events_per_sec=1.2,
        renames_per_sec=0.0,
        avg_entropy=4.3,
        new_file_rate=0.4,
        extension_change_rate=0.0,
        ransom_note_count=0,
        total_events=6,
        window_seconds=5.0,
    )
    res = detector.score(benign)
    assert res.is_ransomware is False
    assert res.detection_layer == "none"
    assert res.risk_level == "Low"


def test_both_layers_fire_with_high_risk_on_ransomware_burst(tmp_path):
    model_path = tmp_path / "model.pkl"
    _train_tiny_rf(model_path)
    detector = TwoLayerDetector(model_path=model_path)

    attack = WindowFeatures(
        events_per_sec=12.0,
        renames_per_sec=5.4,
        avg_entropy=7.85,
        new_file_rate=0.4,
        extension_change_rate=5.4,
        ransom_note_count=2,
        ransom_note_files=["HOW_TO_DECRYPT.txt", "finance_archive/RECOVER_FILES.txt"],
        ransom_note_folders=["sandbox", "sandbox/finance_archive"],
        total_events=60,
        window_seconds=5.0,
        affected_files=["doc1.txt.locked"],
        process_name="python.exe",
        process_pid=4242,
    )
    res = detector.score(attack)
    assert res.is_ransomware is True
    assert res.rule_triggered is True
    assert res.ml_triggered is True
    assert res.detection_layer == "both"
    assert res.risk_level == "High"
    assert res.severity == "critical"
    assert res.ml_probability > 0.8


def test_ransom_note_standalone_rule_triggers_immediate_warning():
    ext = SlidingWindowExtractor(window_seconds=5.0)
    ext.add_event(
        "created",
        "sandbox/HOW_TO_DECRYPT.txt",
        entropy=4.6,
        process_name="ransom_sim.exe",
        process_pid=9999,
    )
    ext.add_event(
        "created",
        "sandbox/sub/RECOVER_FILES.txt",
        entropy=4.6,
        process_name="ransom_sim.exe",
        process_pid=9999,
    )
    feats = ext.extract()
    assert feats.ransom_note_count == 2
    assert len(feats.ransom_note_folders) == 2
    assert feats.process_name == "ransom_sim.exe"
    assert feats.process_pid == 9999

    detector = TwoLayerDetector(model_path=None)
    res = detector.score(feats)
    assert res.is_ransomware is True
    assert res.rule_triggered is True
    assert any("Ransom note drop detected" in r for r in res.rule_reasons)
    assert res.risk_level in ("Medium", "High")


def test_all_risk_levels_low_medium_high(tmp_path):
    model_path = tmp_path / "model.pkl"
    _train_tiny_rf(model_path)
    detector = TwoLayerDetector(model_path=model_path)

    low_res = detector.score(
        WindowFeatures(
            events_per_sec=0.6,
            renames_per_sec=0.0,
            avg_entropy=4.1,
            new_file_rate=0.2,
            extension_change_rate=0.0,
            ransom_note_count=0,
            total_events=3,
            window_seconds=5.0,
        )
    )
    assert low_res.risk_level == "Low"

    # Single-layer borderline activity -> Medium risk
    med_res = detector.score(
        WindowFeatures(
            events_per_sec=1.0,
            renames_per_sec=0.2,
            avg_entropy=4.8,
            new_file_rate=0.2,
            extension_change_rate=0.0,
            ransom_note_count=1,
            ransom_note_files=["HOW_TO_DECRYPT.txt"],
            ransom_note_folders=["sandbox"],
            total_events=2,
            window_seconds=5.0,
        )
    )
    assert med_res.risk_level == "Medium"

    high_res = detector.score(
        WindowFeatures(
            events_per_sec=11.0,
            renames_per_sec=5.0,
            avg_entropy=7.85,
            new_file_rate=0.6,
            extension_change_rate=5.0,
            ransom_note_count=1,
            ransom_note_files=["HOW_TO_DECRYPT.txt"],
            ransom_note_folders=["sandbox"],
            total_events=55,
            window_seconds=5.0,
        )
    )
    assert high_res.risk_level == "High"
