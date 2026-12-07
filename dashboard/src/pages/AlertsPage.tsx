import React, { useCallback, useEffect, useState } from "react";
import { Bell, Mail, Send, Sparkles } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { AlertDeliveryLog, NotificationSettings, SeverityType } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function AlertsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { notify } = useLiveEvents();
  const [settings, setSettings] = useState<NotificationSettings | null>(null);
  const [logs, setLogs] = useState<AlertDeliveryLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState("");

  const [emailEnabled, setEmailEnabled] = useState(true);
  const [recipientsText, setRecipientsText] = useState("");
  const [telegramEnabled, setTelegramEnabled] = useState(false);
  const [telegramChatId, setTelegramChatId] = useState("");
  const [botTokenOverride, setBotTokenOverride] = useState("");
  const [minSeverity, setMinSeverity] = useState<SeverityType>("medium");

  const loadData = useCallback(async () => {
    if (!token || !activeOrg) return;
    setError("");
    try {
      const [cfg, logList] = await Promise.all([
        api.getNotifications(token, activeOrg.id),
        api.listAlertLogs(token, activeOrg.id),
      ]);
      setSettings(cfg);
      setEmailEnabled(cfg.email_enabled);
      setRecipientsText(cfg.email_recipients.join(", "));
      setTelegramEnabled(cfg.telegram_enabled);
      setTelegramChatId(cfg.telegram_chat_id);
      setMinSeverity(cfg.min_severity);
      setLogs(logList);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load alert settings");
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg]);

  useEffect(() => {
    setLoading(true);
    void loadData();
  }, [loadData]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !activeOrg) return;
    setSaving(true);
    setError("");
    try {
      const recipients = recipientsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await api.updateNotifications(token, activeOrg.id, {
        email_enabled: emailEnabled,
        email_recipients: recipients,
        telegram_enabled: telegramEnabled,
        telegram_chat_id: telegramChatId.trim(),
        telegram_bot_token_override: botTokenOverride.trim() || undefined,
        min_severity: minSeverity,
      });
      setSettings(updated);
      setBotTokenOverride("");
      notify("Alert Settings Saved", `Updated notification rules for ${activeOrg.name}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save notification settings");
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (!token || !activeOrg) return;
    setTesting(true);
    try {
      await api.sendTestAlert(token, activeOrg.id);
      notify("Test Alert Dispatched", "Check delivery audit log below for channel outcomes");
      await loadData();
    } catch (err) {
      notify("Test Failed", err instanceof ApiError ? err.message : "Failed to dispatch test", true);
    } finally {
      setTesting(false);
    }
  };

  if (loading && !settings) {
    return <div className="card">Loading notification settings...</div>;
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700 }}>Real-Time Alert Settings</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Configure per-organization SMTP email and Telegram Bot notifications
          </p>
        </div>
        {canWrite && (
          <button type="button" className="btn" disabled={testing} onClick={() => void handleTest()}>
            <Sparkles size={15} aria-hidden="true" />
            {testing ? "Sending..." : "Send Test Alert"}
          </button>
        )}
      </div>

      {error && (
        <div className="card" role="alert" style={{ color: "#fca5a5" }}>
          {error}
        </div>
      )}

      <form onSubmit={handleSave} className="two-col-grid">
        <section className="card" style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
          <div className="card-header" style={{ marginBlockEnd: 0 }}>
            <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Mail size={16} color="var(--accent-primary)" aria-hidden="true" />
              Email Alerts (SMTP)
            </h2>
            <span className={`badge ${settings?.smtp_server_configured ? "badge-online" : "badge-medium"}`}>
              {settings?.smtp_server_configured ? "SMTP Ready" : "SMTP Env Unset"}
            </span>
          </div>

          <label style={{ display: "flex", alignItems: "center", gap: "0.55rem", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={emailEnabled}
              disabled={!canWrite}
              onChange={(e) => setEmailEnabled(e.target.checked)}
            />
            <span>Enable email notifications for incidents</span>
          </label>

          <div className="field-group">
            <label htmlFor="email-recipients" className="field-label">
              Recipient Emails (comma-separated)
            </label>
            <input
              id="email-recipients"
              className="input"
              disabled={!canWrite}
              placeholder="soc@acme.sec, ciso@acme.sec"
              value={recipientsText}
              onChange={(e) => setRecipientsText(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label htmlFor="min-severity" className="field-label">
              Minimum Incident Severity
            </label>
            <select
              id="min-severity"
              className="select"
              disabled={!canWrite}
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as SeverityType)}
            >
              <option value="low">Low and above</option>
              <option value="medium">Medium and above</option>
              <option value="high">High and above</option>
              <option value="critical">Critical only</option>
            </select>
          </div>
        </section>

        <section className="card" style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
          <div className="card-header" style={{ marginBlockEnd: 0 }}>
            <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Send size={16} color="var(--accent-primary)" aria-hidden="true" />
              Telegram Bot Alerts
            </h2>
            <span className={`badge ${settings?.telegram_server_configured || settings?.has_bot_token_override ? "badge-online" : "badge-medium"}`}>
              {settings?.telegram_server_configured || settings?.has_bot_token_override
                ? "Bot Configured"
                : "Token Env Unset"}
            </span>
          </div>

          <label style={{ display: "flex", alignItems: "center", gap: "0.55rem", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={telegramEnabled}
              disabled={!canWrite}
              onChange={(e) => setTelegramEnabled(e.target.checked)}
            />
            <span>Enable instant Telegram alerts</span>
          </label>

          <div className="field-group">
            <label htmlFor="telegram-chat" className="field-label">
              Telegram Chat ID
            </label>
            <input
              id="telegram-chat"
              className="input mono"
              disabled={!canWrite}
              placeholder="e.g., -1001234567890"
              value={telegramChatId}
              onChange={(e) => setTelegramChatId(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label htmlFor="telegram-token" className="field-label">
              Org Bot Token Override (optional)
            </label>
            <input
              id="telegram-token"
              type="password"
              className="input mono"
              disabled={!canWrite}
              placeholder={settings?.has_bot_token_override ? "•••••••• (saved; enter to replace)" : "Uses server SENTINEL_TELEGRAM_BOT_TOKEN if blank"}
              value={botTokenOverride}
              onChange={(e) => setBotTokenOverride(e.target.value)}
            />
          </div>

          {canWrite && (
            <div style={{ marginBlockStart: "auto", display: "flex", justifyContent: "flex-end" }}>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? "Saving..." : "Save Alert Settings"}
              </button>
            </div>
          )}
        </section>
      </form>

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Recent Alert Delivery Audit Log</h2>
          <Bell size={16} color="var(--text-secondary)" aria-hidden="true" />
        </div>
        {logs.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>No outbound alert dispatches logged yet.</p>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="logs-table-caption" className="table-wrapper scroller">
            <table className="soc-table">
              <caption id="logs-table-caption">Outbound alert delivery attempts</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Channel</th>
                  <th scope="col">Recipient</th>
                  <th scope="col">Status</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td data-label="Time" className="mono" style={{ fontSize: "0.79rem" }}>
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td data-label="Channel">
                      <span className="badge badge-low">{l.channel}</span>
                    </td>
                    <td data-label="Recipient" className="mono" style={{ fontSize: "0.8rem" }}>
                      {l.recipient}
                    </td>
                    <td data-label="Status">
                      <span
                        className={`badge ${
                          l.status === "sent"
                            ? "badge-online"
                            : l.status === "failed"
                            ? "badge-alert"
                            : "badge-medium"
                        }`}
                      >
                        {l.status}
                      </span>
                    </td>
                    <td data-label="Detail" style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                      {l.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
