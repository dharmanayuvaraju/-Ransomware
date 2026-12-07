import React, { useCallback, useEffect, useState } from "react";
import { Archive, Copy, KeyRound, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, EnrollmentKey } from "../api/types";
import { Modal } from "../components/Modal";
import { AgentStatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function AgentsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [keys, setKeys] = useState<EnrollmentKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [keyLabel, setKeyLabel] = useState("");
  const [createdKey, setCreatedKey] = useState<EnrollmentKey | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);

  const loadAll = useCallback(async () => {
    if (!token || !activeOrg) return;
    setError("");
    try {
      const [ag, ek] = await Promise.all([
        api.listAgents(token, activeOrg.id),
        api.listEnrollmentKeys(token, activeOrg.id),
      ]);
      setAgents(ag);
      setKeys(ek);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load machines");
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg]);

  useEffect(() => {
    setLoading(true);
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (events.length === 0) return;
    const t = events[0].type;
    if (t.startsWith("agent.") || t.startsWith("incident.")) {
      void loadAll();
    }
  }, [events, loadAll]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !activeOrg || !keyLabel.trim()) return;
    setCreatingKey(true);
    try {
      const res = await api.createEnrollmentKey(token, activeOrg.id, keyLabel.trim());
      setCreatedKey(res);
      setKeyLabel("");
      await loadAll();
    } catch (err) {
      notify("Error", err instanceof ApiError ? err.message : "Failed to generate key", true);
    } finally {
      setCreatingKey(false);
    }
  };

  const handleRevokeKey = async (keyId: string) => {
    if (!token || !activeOrg) return;
    await api.revokeEnrollmentKey(token, activeOrg.id, keyId);
    notify("Key Revoked", "Enrollment key can no longer register new hosts");
    await loadAll();
  };

  const handleResetAgent = async (agentId: string) => {
    if (!token || !activeOrg) return;
    await api.resetAgentStatus(token, activeOrg.id, agentId);
    notify("Host Status Cleared", "Endpoint returned to online state");
    await loadAll();
  };

  const handleDeleteAgent = async (agentId: string, hostname: string) => {
    if (!token || !activeOrg) return;
    await api.deleteAgent(token, activeOrg.id, agentId);
    notify("Agent Removed", `${hostname} removed from fleet`);
    await loadAll();
  };

  const handleBackupAgent = async (agentId: string, hostname: string) => {
    if (!token || !activeOrg) return;
    await api.backupAgentFolder(token, activeOrg.id, agentId);
    notify("Backup Queued", `Backing up clean files on ${hostname}`);
  };

  const copyText = (txt: string) => {
    void navigator.clipboard.writeText(txt);
    notify("Copied", "Copied to clipboard");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700 }}>Protected Machines & Enrollment</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Enrolled endpoints streaming 5-second behavioural telemetry windows
          </p>
        </div>
        <div style={{ display: "flex", gap: "0.6rem" }}>
          <button type="button" className="btn" onClick={() => void loadAll()}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
          {canWrite && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setCreatedKey(null);
                setKeyModalOpen(true);
              }}
            >
              <Plus size={15} aria-hidden="true" />
              Enroll New Machine
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="card" role="alert" style={{ color: "#fca5a5" }}>
          {error}
        </div>
      )}

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Fleet Endpoints ({agents.length})</h2>
        </div>

        {loading && agents.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading fleet inventory...</p>
        ) : agents.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>
            No endpoints enrolled yet. Generate an enrollment key to onboard a machine.
          </p>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="agents-table-caption" className="table-wrapper scroller">
            <table className="soc-table">
              <caption id="agents-table-caption">
                Enrolled endpoint agents for {activeOrg?.name}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Hostname</th>
                  <th scope="col">OS</th>
                  <th scope="col">Watched Path</th>
                  <th scope="col">Status</th>
                  <th scope="col">Last Heartbeat</th>
                  {canWrite && <th scope="col">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {agents.map((ag) => (
                  <tr key={ag.id}>
                    <td data-label="Hostname">
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {ag.hostname}
                      </div>
                      <div className="mono" style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>
                        {ag.api_key_prefix}... • agent v{ag.agent_version} • model {ag.model_version}
                      </div>
                    </td>
                    <td data-label="OS">{ag.os}</td>
                    <td data-label="Watched Path">
                      <span className="mono" style={{ fontSize: "0.8rem" }}>
                        {ag.watched_path}
                      </span>
                    </td>
                    <td data-label="Status">
                      <AgentStatusBadge status={ag.status} />
                    </td>
                    <td data-label="Last Heartbeat">
                      <span className="mono" style={{ fontSize: "0.8rem" }}>
                        {new Date(ag.last_heartbeat_at).toLocaleString()}
                      </span>
                    </td>
                    {canWrite && (
                      <td data-label="Actions">
                        <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn"
                            onClick={() => void handleBackupAgent(ag.id, ag.hostname)}
                          >
                            <Archive size={14} aria-hidden="true" />
                            Backup Now
                          </button>
                          {ag.status === "alert" && (
                            <button
                              type="button"
                              className="btn"
                              onClick={() => void handleResetAgent(ag.id)}
                            >
                              <ShieldCheck size={14} aria-hidden="true" />
                              Clear Alert
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-danger"
                            aria-label={`Remove agent ${ag.hostname}`}
                            onClick={() => void handleDeleteAgent(ag.id, ag.hostname)}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Enrollment Keys ({keys.length})</h2>
          <KeyRound size={16} color="var(--text-secondary)" aria-hidden="true" />
        </div>
        {keys.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>No enrollment keys created yet.</p>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="keys-table-caption" className="table-wrapper scroller">
            <table className="soc-table">
              <caption id="keys-table-caption">Organization agent enrollment keys</caption>
              <thead>
                <tr>
                  <th scope="col">Label</th>
                  <th scope="col">Key Prefix</th>
                  <th scope="col">Uses</th>
                  <th scope="col">State</th>
                  {canWrite && <th scope="col">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td data-label="Label">{k.label}</td>
                    <td data-label="Key Prefix">
                      <span className="mono">{k.key_prefix}...</span>
                    </td>
                    <td data-label="Uses" className="mono">
                      {k.used_count}
                    </td>
                    <td data-label="State">
                      <span className={`badge ${k.revoked ? "badge-offline" : "badge-online"}`}>
                        {k.revoked ? "Revoked" : "Active"}
                      </span>
                    </td>
                    {canWrite && (
                      <td data-label="Actions">
                        {!k.revoked && (
                          <button
                            type="button"
                            className="btn btn-danger"
                            onClick={() => void handleRevokeKey(k.id)}
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Modal
        open={keyModalOpen}
        onClose={() => setKeyModalOpen(false)}
        title="Generate Agent Enrollment Key"
      >
        {!createdKey ? (
          <form onSubmit={handleCreateKey} style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
            <div className="field-group">
              <label htmlFor="enroll-label" className="field-label">
                Key Label / Environment
              </label>
              <input
                id="enroll-label"
                className="input"
                required
                minLength={2}
                placeholder="e.g., Finance Workstations"
                value={keyLabel}
                onChange={(e) => setKeyLabel(e.target.value)}
                autoFocus
              />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.6rem" }}>
              <button type="button" className="btn" onClick={() => setKeyModalOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={creatingKey}>
                {creatingKey ? "Generating..." : "Create Key"}
              </button>
            </div>
          </form>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
            <p style={{ fontSize: "0.86rem", color: "#fbbf24" }}>
              Copy this enrollment key now — it will not be shown in full again.
            </p>
            <div className="code-block">{createdKey.raw_key}</div>
            <button
              type="button"
              className="btn"
              onClick={() => copyText(createdKey.raw_key || "")}
            >
              <Copy size={14} aria-hidden="true" />
              Copy Key
            </button>
            <div className="field-label">Run on endpoint machine:</div>
            <div className="code-block">
              {`python -m sentinel_agent.cli enroll --server-url ${window.location.origin} --key ${createdKey.raw_key} --watch-path ./sandbox\npython -m sentinel_agent.cli run --server-url ${window.location.origin} --watch-path ./sandbox`}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
