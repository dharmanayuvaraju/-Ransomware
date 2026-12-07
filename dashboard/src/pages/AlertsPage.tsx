import { useCallback, useEffect, useState } from "react";
import { AlertCircle, Bell, ListChecks, Send, SlidersHorizontal } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { AlertDeliveryLog, NotificationSettings, SeverityType } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  RelativeTime,
  Select,
  SkeletonTable,
  Switch,
  type ColumnDef,
} from "../ui";

type AlertSection = "channels" | "routing" | "logs";

export function AlertsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { notify } = useLiveEvents();

  const [section, setSection] = useState<AlertSection>("channels");
  const [settings, setSettings] = useState<NotificationSettings | null>(null);
  const [draft, setDraft] = useState<{
    email_enabled: boolean;
    recipientsText: string;
    telegram_enabled: boolean;
    telegram_chat_id: string;
    botToken: string;
    min_severity: SeverityType;
  } | null>(null);
  const [logs, setLogs] = useState<AlertDeliveryLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const hydrateDraft = (s: NotificationSettings) => ({
    email_enabled: s.email_enabled,
    recipientsText: (s.email_recipients || []).join(", "),
    telegram_enabled: s.telegram_enabled,
    telegram_chat_id: s.telegram_chat_id || "",
    botToken: "",
    min_severity: s.min_severity,
  });

  const loadData = useCallback(async () => {
    if (!token || !activeOrg) return;
    try {
      const [cfg, logRows] = await Promise.all([
        api.getNotifications(token, activeOrg.id),
        api.listAlertLogs(token, activeOrg.id),
      ]);
      setSettings(cfg);
      setDraft(hydrateDraft(cfg));
      setLogs(logRows);
    } catch (err) {
      notify("Failed to load alert rules", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, notify]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const isDirty = Boolean(
    settings &&
      draft &&
      (draft.email_enabled !== settings.email_enabled ||
        draft.recipientsText !== (settings.email_recipients || []).join(", ") ||
        draft.telegram_enabled !== settings.telegram_enabled ||
        draft.telegram_chat_id !== (settings.telegram_chat_id || "") ||
        draft.min_severity !== settings.min_severity ||
        draft.botToken.trim().length > 0)
  );

  const handleSave = async () => {
    if (!token || !activeOrg || !draft) return;
    setSaving(true);
    try {
      const recipients = draft.recipientsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await api.updateNotifications(token, activeOrg.id, {
        email_enabled: draft.email_enabled,
        email_recipients: recipients,
        telegram_enabled: draft.telegram_enabled,
        telegram_chat_id: draft.telegram_chat_id,
        telegram_bot_token_override: draft.botToken.trim() || undefined,
        min_severity: draft.min_severity,
      });
      setSettings(updated);
      setDraft(hydrateDraft(updated));
      notify("Alert rules saved", `Minimum severity: ${updated.min_severity}`);
    } catch (err) {
      notify("Save failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (!token || !activeOrg) return;
    setTesting(true);
    try {
      const dispatched = await api.sendTestAlert(token, activeOrg.id);
      setLogs((prev) => [...dispatched, ...prev].slice(0, 50));
      notify("Test alert dispatched", `${dispatched.length} delivery attempt(s) logged`);
    } catch (err) {
      notify("Test failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setTesting(false);
    }
  };

  const logColumns: ColumnDef<AlertDeliveryLog>[] = [
    {
      key: "channel",
      header: "Channel",
      render: (l) => <Badge>{l.channel}</Badge>,
    },
    {
      key: "recipient",
      header: "Recipient",
      render: (l) => <span className="mono snl-text-xs">{l.recipient}</span>,
    },
    {
      key: "status",
      header: "Status",
      render: (l) => (
        <Badge tone={l.status === "sent" ? "ok" : l.status === "failed" ? "critical" : "medium"}>
          {l.status}
        </Badge>
      ),
    },
    {
      key: "detail",
      header: "Detail",
      wrap: true,
      render: (l) => <span className="snl-text-xs snl-muted">{l.detail}</span>,
    },
    {
      key: "created_at",
      header: "Timestamp",
      render: (l) => <RelativeTime value={l.created_at} className="snl-text-xs snl-muted" />,
    },
  ];

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Alert rules</h1>
          <p className="snl-page-subtitle">
            Configure Email/Telegram dispatch channels, severity thresholds, and audit logs.
          </p>
        </div>
        {canWrite && (
          <div className="snl-page-actions">
            <Button loading={testing} onClick={() => void handleTest()}>
              <Send size={14} strokeWidth={1.5} />
              <span>Send test alert</span>
            </Button>
          </div>
        )}
      </div>

      {loading || !draft || !settings ? (
        <SkeletonTable rows={5} />
      ) : (
        <div className="snl-settings-layout">
          <nav className="snl-subnav" aria-label="Alert rule sections">
            <button
              type="button"
              className={`snl-subnav-item ${section === "channels" ? "is-active" : ""}`.trim()}
              onClick={() => setSection("channels")}
            >
              <Bell size={15} strokeWidth={1.5} />
              <span>Channels</span>
            </button>
            <button
              type="button"
              className={`snl-subnav-item ${section === "routing" ? "is-active" : ""}`.trim()}
              onClick={() => setSection("routing")}
            >
              <SlidersHorizontal size={15} strokeWidth={1.5} />
              <span>Severity routing</span>
            </button>
            <button
              type="button"
              className={`snl-subnav-item ${section === "logs" ? "is-active" : ""}`.trim()}
              onClick={() => setSection("logs")}
            >
              <ListChecks size={15} strokeWidth={1.5} />
              <span>Delivery log ({logs.length})</span>
            </button>
          </nav>

          <div className="snl-stack-md">
            {section === "channels" && (
              <div className="snl-stack-md">
                <Card
                  title="Email notifications (SMTP)"
                  meta="Send immediate incident summaries to SOC recipients"
                  actions={
                    <div className="snl-row">
                      {!settings.smtp_server_configured && (
                        <Badge tone="medium">
                          <AlertCircle size={12} strokeWidth={1.75} />
                          Audit-only (no SMTP host)
                        </Badge>
                      )}
                      <Switch
                        ariaLabel="Enable email alerts"
                        disabled={!canWrite}
                        checked={draft.email_enabled}
                        onCheckedChange={(v) => setDraft({ ...draft, email_enabled: v })}
                      />
                    </div>
                  }
                >
                  <div className="snl-field">
                    <label htmlFor="email-recipients" className="snl-label">
                      Recipient addresses (comma-separated)
                    </label>
                    <input
                      id="email-recipients"
                      className="snl-input"
                      disabled={!canWrite || !draft.email_enabled}
                      value={draft.recipientsText}
                      onChange={(e) => setDraft({ ...draft, recipientsText: e.target.value })}
                      placeholder="soc@company.io, ciso@company.io"
                    />
                  </div>
                </Card>

                <Card
                  title="Telegram bot webhook"
                  meta="Push real-time containment messages to a SOC chat channel"
                  actions={
                    <div className="snl-row">
                      {!settings.telegram_server_configured && !settings.has_bot_token_override && (
                        <Badge tone="neutral">No bot token</Badge>
                      )}
                      <Switch
                        ariaLabel="Enable Telegram alerts"
                        disabled={!canWrite}
                        checked={draft.telegram_enabled}
                        onCheckedChange={(v) => setDraft({ ...draft, telegram_enabled: v })}
                      />
                    </div>
                  }
                >
                  <div className="snl-split-2">
                    <div className="snl-field">
                      <label htmlFor="tg-chat" className="snl-label">
                        Chat ID
                      </label>
                      <input
                        id="tg-chat"
                        className="snl-input mono"
                        disabled={!canWrite || !draft.telegram_enabled}
                        value={draft.telegram_chat_id}
                        onChange={(e) => setDraft({ ...draft, telegram_chat_id: e.target.value })}
                        placeholder="-100192837465"
                      />
                    </div>
                    <div className="snl-field">
                      <label htmlFor="tg-token" className="snl-label">
                        Bot token override (optional)
                      </label>
                      <input
                        id="tg-token"
                        type="password"
                        className="snl-input mono"
                        disabled={!canWrite || !draft.telegram_enabled}
                        value={draft.botToken}
                        onChange={(e) => setDraft({ ...draft, botToken: e.target.value })}
                        placeholder={settings.has_bot_token_override ? "•••••••• (configured)" : "Leave blank to use server token"}
                      />
                    </div>
                  </div>
                </Card>
              </div>
            )}

            {section === "routing" && (
              <Card
                title="Severity threshold"
                meta="Only incidents meeting or exceeding this severity dispatch external alerts"
              >
                <div className="snl-row-between">
                  <div className="snl-stack-xs">
                    <span className="snl-text-sm">Minimum alert severity</span>
                    <span className="snl-text-xs snl-muted">
                      Score bands: Low (0–39), Medium (40–69), High (70–89), Critical (90–100).
                    </span>
                  </div>
                  <Select
                    ariaLabel="Minimum alert severity"
                    value={draft.min_severity}
                    onValueChange={(v) =>
                      canWrite && setDraft({ ...draft, min_severity: v as SeverityType })
                    }
                    options={[
                      { value: "low", label: "Low (0+)" },
                      { value: "medium", label: "Medium (40+)" },
                      { value: "high", label: "High (70+)" },
                      { value: "critical", label: "Critical (90+)" },
                    ]}
                  />
                </div>
              </Card>
            )}

            {section === "logs" && (
              <DataTable
                data={logs}
                columns={logColumns}
                rowKey={(l) => l.id}
                emptyState={
                  <EmptyState
                    title="No alert deliveries logged"
                    description="Click Send test alert or trigger an incident to inspect dispatch records."
                  />
                }
              />
            )}

            {isDirty && canWrite && (
              <div className="snl-unsaved-bar" role="region" aria-label="Unsaved changes">
                <span className="snl-text-sm">You have unsaved alert configuration changes.</span>
                <div className="snl-row">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => settings && setDraft(hydrateDraft(settings))}
                  >
                    Discard
                  </Button>
                  <Button size="sm" variant="primary" loading={saving} onClick={() => void handleSave()}>
                    Save changes
                  </Button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
