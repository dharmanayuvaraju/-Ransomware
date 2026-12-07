import { useCallback, useEffect, useState } from "react";
import { BarChart3, CheckCircle2, RefreshCw } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { ModelMetadata } from "../api/types";
import { useAuth } from "../context/AuthContext";

export function ModelPage() {
  const { token } = useAuth();
  const [meta, setMeta] = useState<ModelMetadata | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadMeta = useCallback(async () => {
    if (!token) return;
    setError("");
    try {
      const m = await api.getModelMetadata(token);
      setMeta(m);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load ML model metadata");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    setLoading(true);
    void loadMeta();
  }, [loadMeta]);

  if (loading && !meta) {
    return <div className="card">Loading ML model evaluation metrics...</div>;
  }

  if (error) {
    return (
      <div className="card" role="alert">
        <p style={{ color: "#fca5a5", marginBlockEnd: "0.65rem" }}>{error}</p>
        <button type="button" className="btn" onClick={() => void loadMeta()}>
          Retry
        </button>
      </div>
    );
  }

  if (!meta) return null;

  const cm = meta.confusion_matrix?.length === 2 ? meta.confusion_matrix : [[0, 0], [0, 0]];
  const tn = cm[0][0] ?? 0;
  const fp = cm[0][1] ?? 0;
  const fn = cm[1][0] ?? 0;
  const tp = cm[1][1] ?? 0;

  const sortedImportances = Object.entries(meta.feature_importances).sort((a, b) => b[1] - a[1]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <BarChart3 size={22} color="var(--accent-primary)" aria-hidden="true" />
            ML Model Evaluation & Telemetry Features
          </h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Central Random Forest classifier (<span className="mono">{meta.version}</span>) distributed to endpoint agents
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadMeta()}>
          <RefreshCw size={15} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {/* All 4 scalar metrics */}
      <div className="kpi-grid">
        <div className="card">
          <div className="field-label">Holdout Accuracy</div>
          <div className="mono" style={{ fontSize: "1.8rem", fontWeight: 700, color: "#34d399", marginBlockStart: "0.3rem" }}>
            {(meta.accuracy * 100).toFixed(2)}%
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
            25% stratified test split ({meta.test_samples} samples)
          </div>
        </div>
        <div className="card">
          <div className="field-label">Precision</div>
          <div className="mono" style={{ fontSize: "1.8rem", fontWeight: 700, color: "var(--accent-primary)", marginBlockStart: "0.3rem" }}>
            {(meta.precision * 100).toFixed(2)}%
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
            Low false-positive rate on benign bursts
          </div>
        </div>
        <div className="card">
          <div className="field-label">Recall</div>
          <div className="mono" style={{ fontSize: "1.8rem", fontWeight: 700, color: "var(--accent-primary)", marginBlockStart: "0.3rem" }}>
            {(meta.recall * 100).toFixed(2)}%
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
            Ransomware attack capture rate
          </div>
        </div>
        <div className="card">
          <div className="field-label">F1 Score</div>
          <div className="mono" style={{ fontSize: "1.8rem", fontWeight: 700, color: "#34d399", marginBlockStart: "0.3rem" }}>
            {(meta.f1 * 100).toFixed(2)}%
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
            Harmonic mean of precision & recall
          </div>
        </div>
      </div>

      <div className="two-col-grid">
        {/* 5th Metric: Confusion Matrix */}
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Confusion Matrix (25% Holdout Set)</h2>
            <span className="badge badge-online">
              <CheckCircle2 size={13} aria-hidden="true" />
              {meta.train_samples} train / {meta.test_samples} test
            </span>
          </div>

          <div tabIndex={0} role="region" aria-labelledby="cm-caption" className="table-wrapper">
            <table className="soc-table">
              <caption id="cm-caption">Actual class vs. Predicted class counts</caption>
              <thead>
                <tr>
                  <th scope="col">Actual \ Predicted</th>
                  <th scope="col">Pred: Benign (0)</th>
                  <th scope="col">Pred: Ransomware (1)</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">Actual: Benign (0)</th>
                  <td data-label="Pred: Benign" className="mono" style={{ color: "#34d399", fontWeight: 700 }}>
                    {tn} (True Negative)
                  </td>
                  <td data-label="Pred: Ransomware" className="mono" style={{ color: fp > 0 ? "#f87171" : "var(--text-secondary)" }}>
                    {fp} (False Positive)
                  </td>
                </tr>
                <tr>
                  <th scope="row">Actual: Ransomware (1)</th>
                  <td data-label="Pred: Benign" className="mono" style={{ color: fn > 0 ? "#f87171" : "var(--text-secondary)" }}>
                    {fn} (False Negative)
                  </td>
                  <td data-label="Pred: Ransomware" className="mono" style={{ color: "#34d399", fontWeight: 700 }}>
                    {tp} (True Positive)
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div style={{ marginBlockStart: "0.85rem", fontSize: "0.8rem", color: "var(--text-secondary)" }}>
            Algorithm: <span className="mono">{meta.algorithm}</span>
            <br />
            Trained at: <span className="mono">{new Date(meta.trained_at).toLocaleString()}</span>
          </div>
        </section>

        {/* Feature Importances */}
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Behavioural Feature Importances (Gini)</h2>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
            {sortedImportances.map(([feat, weight]) => (
              <div key={feat}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem", marginBlockEnd: "0.25rem" }}>
                  <span className="mono">{feat}</span>
                  <span className="mono" style={{ color: "var(--accent-primary)" }}>
                    {(weight * 100).toFixed(1)}%
                  </span>
                </div>
                <div style={{ blockSize: "8px", background: "var(--bg-canvas)", borderRadius: "999px", overflow: "hidden" }}>
                  <div
                    style={{
                      inlineSize: `${Math.min(100, Math.max(2, weight * 100))}%`,
                      blockSize: "100%",
                      background: "linear-gradient(90deg, #0284c7, #38bdf8)",
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
