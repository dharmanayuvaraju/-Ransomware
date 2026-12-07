"""Two-layer ransomware detection engine: deterministic rules + Random Forest ML."""

from dataclasses import dataclass, field
import logging
from pathlib import Path
from typing import Any, List, Optional

import joblib
import numpy as np

from sentinel_agent.features import FEATURE_NAMES, WindowFeatures

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    """Output from scoring a 5-second behavioural window."""

    is_ransomware: bool
    severity: str  # "none" | "low" | "medium" | "high" | "critical"
    risk_level: str  # "Low" | "Medium" | "High"
    detection_layer: str  # "none" | "rule" | "ml" | "both"
    rule_triggered: bool
    ml_triggered: bool
    rule_reasons: List[str] = field(default_factory=list)
    ml_probability: float = 0.0
    risk_score: int = 0
    model_version: str = "unloaded"
    features: Optional[WindowFeatures] = None


class TwoLayerDetector:
    """Scores sliding-window features with Layer 1 rules then Layer 2 Random Forest.

    Risk Level Thresholds (0–100 ``risk_score``):
      - ``Low``:    ``risk_score < 35`` and no rule/ML detection triggered.
      - ``Medium``: ``35 <= risk_score < 70`` (or single-layer moderate anomaly).
      - ``High``:   ``risk_score >= 70`` (or both layers fire / mass encryption + high entropy).
    """

    def __init__(
        self,
        model_path: Optional[Path] = None,
        rule_rename_threshold: float = 2.5,
        rule_entropy_threshold: float = 6.8,
        rule_ext_change_threshold: float = 2.0,
        rule_events_threshold: float = 8.0,
        ml_threshold: float = 0.65,
    ) -> None:
        self.rule_rename_threshold = rule_rename_threshold
        self.rule_entropy_threshold = rule_entropy_threshold
        self.rule_ext_change_threshold = rule_ext_change_threshold
        self.rule_events_threshold = rule_events_threshold
        self.ml_threshold = ml_threshold

        self.model: Any = None
        self.model_version: str = "unloaded"
        if model_path is not None and model_path.exists():
            self.load_model(model_path)

    def load_model(self, model_path: Path) -> bool:
        """Load a serialized scikit-learn RandomForest model artifact from disk."""
        try:
            artifact = joblib.load(model_path)
            if isinstance(artifact, dict) and "model" in artifact:
                self.model = artifact["model"]
                self.model_version = str(artifact.get("version", "v1.0.0"))
            else:
                self.model = artifact
                self.model_version = "v1.0.0"
            logger.info("Loaded ML model %s from %s", self.model_version, model_path)
            return True
        except Exception as exc:  # pragma: no cover - defensive load guard
            logger.warning("Failed to load ML model from %s: %s", model_path, exc)
            self.model = None
            self.model_version = "unloaded"
            return False

    def _evaluate_rules(self, features: WindowFeatures) -> List[str]:
        """Layer 1: fast deterministic behavioural heuristics (including ransom note rule)."""
        reasons: List[str] = []

        if features.ransom_note_count >= 1:
            folder_cnt = max(1, len(features.ransom_note_folders))
            sample_names = ", ".join(Path(p).name for p in features.ransom_note_files[:3])
            reasons.append(
                f"Ransom note drop detected ({sample_names}) across {folder_cnt} folder(s)"
            )

        if (
            features.renames_per_sec >= self.rule_rename_threshold
            and features.avg_entropy >= self.rule_entropy_threshold
        ):
            reasons.append(
                f"Rapid renames ({features.renames_per_sec:.2f}/s) combined with "
                f"high Shannon entropy ({features.avg_entropy:.2f} bits/byte)"
            )

        if (
            features.extension_change_rate >= self.rule_ext_change_threshold
            and features.avg_entropy >= self.rule_entropy_threshold
        ):
            reasons.append(
                f"Mass extension mutation ({features.extension_change_rate:.2f}/s) "
                f"with encrypted-like entropy ({features.avg_entropy:.2f})"
            )

        if (
            features.events_per_sec >= self.rule_events_threshold
            and features.avg_entropy >= 7.2
            and (features.renames_per_sec >= 1.0 or features.extension_change_rate >= 1.0)
        ):
            reasons.append(
                f"High-velocity file encryption burst ({features.events_per_sec:.2f} events/s, "
                f"entropy {features.avg_entropy:.2f})"
            )

        return reasons

    def _evaluate_ml(self, features: WindowFeatures) -> float:
        """Layer 2: Random Forest probability score for ransomware behaviour."""
        if self.model is None or features.total_events == 0:
            return 0.0

        vector = np.array([features.to_vector()], dtype=float)
        # Gracefully handle 5-feature legacy model.pkl if not yet retrained
        expected_features = getattr(self.model, "n_features_in_", len(FEATURE_NAMES))
        if vector.shape[1] > expected_features:
            vector = vector[:, :expected_features]

        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(vector)[0]
            classes = list(getattr(self.model, "classes_", [0, 1]))
            if 1 in classes:
                return float(probs[classes.index(1)])
            return float(probs[-1])

        pred = float(self.model.predict(vector)[0])
        return pred

    def score(self, features: WindowFeatures) -> DetectionResult:
        """Run Layer 1 rules followed by Layer 2 Random Forest classification."""
        if features.total_events == 0:
            return DetectionResult(
                is_ransomware=False,
                severity="none",
                risk_level="Low",
                detection_layer="none",
                rule_triggered=False,
                ml_triggered=False,
                rule_reasons=[],
                ml_probability=0.0,
                risk_score=0,
                model_version=self.model_version,
                features=features,
            )

        rule_reasons = self._evaluate_rules(features)
        rule_triggered = len(rule_reasons) > 0

        ml_prob = round(self._evaluate_ml(features), 4)
        min_events_for_ml = 1 if features.ransom_note_count >= 1 else 3
        ml_triggered = ml_prob >= self.ml_threshold and features.total_events >= min_events_for_ml

        if rule_triggered and ml_triggered:
            layer = "both"
        elif rule_triggered:
            layer = "rule"
        elif ml_triggered:
            layer = "ml"
        else:
            layer = "none"

        is_ransomware = rule_triggered or ml_triggered

        # Compute 0-100 risk score and Low / Medium / High risk level
        entropy_norm = min(max((features.avg_entropy - 4.0) / 4.0, 0.0), 1.0)
        rename_norm = min(features.renames_per_sec / max(self.rule_rename_threshold * 2, 1.0), 1.0)
        high_severity_rule = (
            (
                features.avg_entropy >= self.rule_entropy_threshold
                and (
                    features.renames_per_sec >= self.rule_rename_threshold
                    or features.extension_change_rate >= self.rule_ext_change_threshold
                )
            )
            or (
                features.ransom_note_count >= 2
                or (features.ransom_note_count >= 1 and (features.extension_change_rate > 0 or features.avg_entropy >= 6.5))
            )
        )
        if high_severity_rule:
            rule_score = 78.0
        elif rule_triggered:
            rule_score = 50.0
        else:
            rule_score = 20.0 * entropy_norm + 15.0 * rename_norm

        risk_score = int(min(100, round(max(ml_prob * 100.0, rule_score + ml_prob * 25.0))))

        if not is_ransomware:
            if risk_score >= 40:
                severity = "medium"
                risk_level = "Medium"
            elif risk_score >= 30:
                severity = "low"
                risk_level = "Low"
            else:
                severity = "none"
                risk_level = "Medium" if risk_score >= 35 else "Low"
        elif risk_score >= 90:
            severity = "critical"
            risk_level = "High"
        elif risk_score >= 70 or high_severity_rule:
            # Keep score-aligned severity unless elevated to critical (>=90)
            severity = "critical" if risk_score >= 90 else "high"
            risk_level = "High"
        else:
            severity = "medium" if risk_score >= 40 else "low"
            risk_level = "Medium"

        return DetectionResult(
            is_ransomware=is_ransomware,
            severity=severity,
            risk_level=risk_level,
            detection_layer=layer,
            rule_triggered=rule_triggered,
            ml_triggered=ml_triggered,
            rule_reasons=rule_reasons,
            ml_probability=ml_prob,
            risk_score=risk_score,
            model_version=self.model_version,
            features=features,
        )


__all__ = ["DetectionResult", "TwoLayerDetector", "FEATURE_NAMES"]
