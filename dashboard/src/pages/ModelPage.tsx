import { useEffect, useState } from "react";
import { Cpu } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { ModelMetadata } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Card,
  EmptyState,
  KeyValue,
  RelativeTime,
  Select,
  Skeleton,
  StatCard,
} from "../ui";

function errorToneClass(rate: number): string {
  if (rate <= 0) return "snl-cm-cell-err-low";
  if (rate < 0.08) return "snl-cm-cell-err-low";
  if (rate < 0.2) return "snl-cm-cell-err-mid";
  return "snl-cm-cell-err-high";
}

export function ModelPage() {
  const { token } = useAuth();
  const { notify } = useLiveEvents();

  const [meta, setMeta] = useState<ModelMetadata | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<string>("latest");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    setLoading(true);
    api
      .getModelMetadata(token)
      .then((m) => {
        if (cancelled) return;
        setMeta(m);
        setSelectedVersion(m.version);
      })
      .catch((err) => {
        if (!cancelled) {
          notify("Failed to load model metadata", err instanceof ApiError ? err.message : "Error", true);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token, notify]);

  if (loading && !meta) {
    return (
      <div className="snl-stack-lg">
        <div className="snl-kpi-grid">
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
        </div>
        <Skeleton className="snl-skel-chart" />
      </div>
    );
  }

  if (!meta) {
    return (
      <EmptyState
        icon={<Cpu size={24} strokeWidth={1.5} />}
        title="No trained model artifact found"
        description="Run train_model.py to build and register the Random Forest classifier."
      />
    );
  }

  const cm = meta.confusion_matrix || [
    [0, 0],
    [0, 0],
  ];
  const tn = cm[0]?.[0] ?? 0;
  const fp = cm[0]?.[1] ?? 0;
  const fn = cm[1]?.[0] ?? 0;
  const tp = cm[1]?.[1] ?? 0;

  const actualNegTotal = Math.max(1, tn + fp);
  const actualPosTotal = Math.max(1, fn + tp);
  const tnPct = (tn / actualNegTotal) * 100;
  const fpPct = (fp / actualNegTotal) * 100;
  const fnPct = (fn / actualPosTotal) * 100;
  const tpPct = (tp / actualPosTotal) * 100;

  const sortedFeatures = Object.entries(meta.feature_importances || {}).sort(
    (a, b) => b[1] - a[1]
  );

  const fmtCv = (key: string) => {
    const cv = meta.cv_metrics?.[key];
    if (!cv) return "Holdout validation";
    return `CV ${(cv.mean * 100).toFixed(1)}% ± ${(cv.std * 100).toFixed(1)}%`;
  };

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Detection Model</h1>
          <p className="snl-page-subtitle">
            Evaluation metrics, confusion matrix, and behavioural feature importances.
          </p>
        </div>
        <div className="snl-page-actions">
          <Badge tone="accent">{meta.algorithm}</Badge>
          <Select
            ariaLabel="Select model version"
            value={selectedVersion}
            onValueChange={setSelectedVersion}
            options={[{ value: meta.version, label: `Active · ${meta.version}` }]}
          />
        </div>
      </div>

      {/* 4 Core Classifier Metrics */}
      <div className="snl-kpi-grid">
        <StatCard
          label="Accuracy"
          value={meta.accuracy * 100}
          decimals={1}
          suffix="%"
          sub={<span>{fmtCv("accuracy")}</span>}
        />
        <StatCard
          label="Precision"
          value={meta.precision * 100}
          decimals={1}
          suffix="%"
          sub={<span>{fmtCv("precision")}</span>}
        />
        <StatCard
          label="Recall"
          value={meta.recall * 100}
          decimals={1}
          suffix="%"
          sub={<span>{fmtCv("recall")}</span>}
        />
        <StatCard
          label="F1 Score"
          value={meta.f1 * 100}
          decimals={1}
          suffix="%"
          sub={<span>{fmtCv("f1")}</span>}
        />
      </div>

      <div className="snl-split-2">
        {/* Native 2x2 Confusion Matrix */}
        <Card
          title="Confusion Matrix"
          meta={`Holdout test set (${meta.test_samples} windows)`}
        >
          <div className="snl-cm-wrap">
            <div className="snl-cm-header-axis">Predicted</div>
            <div className="snl-cm-body">
              <div className="snl-cm-y-axis">Actual</div>
              <div className="snl-cm-matrix">
                <div />
                <div className="snl-cm-col-head">Benign</div>
                <div className="snl-cm-col-head">Ransomware</div>

                <div className="snl-cm-row-head">Benign</div>
                <div className="snl-cm-cell snl-cm-cell-diag">
                  <span className="snl-cm-tag">TN</span>
                  <span className="snl-cm-count">{tn}</span>
                  <span className="snl-cm-pct">{tnPct.toFixed(1)}%</span>
                </div>
                <div className={`snl-cm-cell ${errorToneClass(fp / actualNegTotal)}`}>
                  <span className="snl-cm-tag">FP</span>
                  <span className="snl-cm-count">{fp}</span>
                  <span className="snl-cm-pct">{fpPct.toFixed(1)}%</span>
                </div>

                <div className="snl-cm-row-head">Ransomware</div>
                <div className={`snl-cm-cell ${errorToneClass(fn / actualPosTotal)}`}>
                  <span className="snl-cm-tag">FN</span>
                  <span className="snl-cm-count">{fn}</span>
                  <span className="snl-cm-pct">{fnPct.toFixed(1)}%</span>
                </div>
                <div className="snl-cm-cell snl-cm-cell-diag">
                  <span className="snl-cm-tag">TP</span>
                  <span className="snl-cm-count">{tp}</span>
                  <span className="snl-cm-pct">{tpPct.toFixed(1)}%</span>
                </div>
              </div>
            </div>
          </div>
        </Card>

        {/* Single Horizontal Bar Feature Importance */}
        <Card
          title="Feature Importance"
          meta="Gini impurity reduction across Random Forest trees"
        >
          <div className="snl-hbars">
            {sortedFeatures.map(([name, weight]) => {
              const pct = Math.max(0, Math.min(100, weight * 100));
              return (
                <div key={name} className="snl-hbar-row">
                  <span className="snl-hbar-label" title={name}>
                    {name}
                  </span>
                  <progress
                    className="snl-progress"
                    value={pct}
                    max={100}
                    aria-label={`${name} importance ${pct.toFixed(1)}%`}
                  />
                  <span className="snl-hbar-pct">{pct.toFixed(1)}%</span>
                </div>
              );
            })}
          </div>
        </Card>
      </div>

      {/* Model Artifact KeyValue Summary */}
      <Card title="Artifact Specification">
        <KeyValue
          items={[
            { label: "Version", value: meta.version },
            { label: "Algorithm", value: meta.algorithm },
            { label: "Cross-validation folds", value: `${meta.cv_folds}-fold stratified` },
            {
              label: "Dataset split",
              value: `${meta.train_samples} train / ${meta.test_samples} test windows`,
            },
            { label: "Input feature count", value: `${meta.features.length} behavioural signals` },
            { label: "Trained", value: <RelativeTime value={meta.trained_at} /> },
          ]}
        />
      </Card>
    </div>
  );
}
