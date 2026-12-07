import React, { useCallback, useEffect, useState } from "react";
import { Plus, Trash2, Users } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { RoleType, TeamMember } from "../api/types";
import { Modal } from "../components/Modal";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function TeamPage() {
  const { token, activeOrg, user, canWrite, isOwner } = useAuth();
  const { notify } = useLiveEvents();
  const [members, setMembers] = useState<TeamMember[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [inviteOpen, setInviteOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<RoleType>("analyst");
  const [submitting, setSubmitting] = useState(false);
  const [inviteErr, setInviteErr] = useState("");

  const loadMembers = useCallback(async () => {
    if (!token || !activeOrg) return;
    setError("");
    try {
      const list = await api.listMembers(token, activeOrg.id);
      setMembers(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load team members");
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg]);

  useEffect(() => {
    setLoading(true);
    void loadMembers();
  }, [loadMembers]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !activeOrg) return;
    setSubmitting(true);
    setInviteErr("");
    try {
      await api.inviteMember(token, activeOrg.id, {
        email: email.trim(),
        full_name: fullName.trim() || undefined,
        password: password || undefined,
        role,
      });
      setEmail("");
      setFullName("");
      setPassword("");
      setRole("analyst");
      setInviteOpen(false);
      notify("Member Added", `Granted ${role} access in ${activeOrg.name}`);
      await loadMembers();
    } catch (err) {
      setInviteErr(err instanceof ApiError ? err.message : "Failed to add member");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRoleChange = async (userId: string, nextRole: RoleType) => {
    if (!token || !activeOrg) return;
    try {
      await api.updateMemberRole(token, activeOrg.id, userId, nextRole);
      notify("Role Updated", `Updated role to ${nextRole}`);
      await loadMembers();
    } catch (err) {
      notify("Update Denied", err instanceof ApiError ? err.message : "Role change failed", true);
    }
  };

  const handleRemove = async (userId: string, memberEmail: string) => {
    if (!token || !activeOrg) return;
    try {
      await api.removeMember(token, activeOrg.id, userId);
      notify("Member Removed", `${memberEmail} removed from ${activeOrg.name}`);
      await loadMembers();
    } catch (err) {
      notify("Remove Denied", err instanceof ApiError ? err.message : "Failed to remove member", true);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700 }}>Team & Role-Based Access Control</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Manage SOC operators for {activeOrg?.name} (Owner, Admin, Analyst read-only)
          </p>
        </div>
        {canWrite && (
          <button type="button" className="btn btn-primary" onClick={() => setInviteOpen(true)}>
            <Plus size={15} aria-hidden="true" />
            Invite Member
          </button>
        )}
      </div>

      {error && (
        <div className="card" role="alert" style={{ color: "#fca5a5" }}>
          {error}
        </div>
      )}

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Organization Members ({members.length})</h2>
          <Users size={16} color="var(--text-secondary)" aria-hidden="true" />
        </div>
        {loading && members.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading team roster...</p>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="team-table-caption" className="table-wrapper scroller">
            <table className="soc-table">
              <caption id="team-table-caption">Members of {activeOrg?.name}</caption>
              <thead>
                <tr>
                  <th scope="col">Operator</th>
                  <th scope="col">Email</th>
                  <th scope="col">Role</th>
                  <th scope="col">Joined</th>
                  {canWrite && <th scope="col">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.user_id}>
                    <td data-label="Operator" style={{ fontWeight: 600 }}>
                      {m.full_name}
                      {m.user_id === user?.id && (
                        <span className="badge badge-low" style={{ marginInlineStart: "0.45rem" }}>
                          You
                        </span>
                      )}
                    </td>
                    <td data-label="Email" className="mono" style={{ fontSize: "0.8rem" }}>
                      {m.email}
                    </td>
                    <td data-label="Role">
                      {isOwner && m.user_id !== user?.id ? (
                        <select
                          aria-label={`Role for ${m.email}`}
                          className="select"
                          style={{ inlineSize: "auto" }}
                          value={m.role}
                          onChange={(e) => void handleRoleChange(m.user_id, e.target.value as RoleType)}
                        >
                          <option value="owner">owner</option>
                          <option value="admin">admin</option>
                          <option value="analyst">analyst</option>
                        </select>
                      ) : (
                        <span className="badge badge-low">{m.role}</span>
                      )}
                    </td>
                    <td data-label="Joined" className="mono" style={{ fontSize: "0.8rem" }}>
                      {new Date(m.joined_at).toLocaleDateString()}
                    </td>
                    {canWrite && (
                      <td data-label="Actions">
                        {m.user_id !== user?.id && (m.role !== "owner" || isOwner) && (
                          <button
                            type="button"
                            className="btn btn-danger"
                            aria-label={`Remove ${m.email}`}
                            onClick={() => void handleRemove(m.user_id, m.email)}
                          >
                            <Trash2 size={14} aria-hidden="true" />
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

      <Modal open={inviteOpen} onClose={() => setInviteOpen(false)} title="Invite Team Member">
        <form onSubmit={handleInvite} style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
          <div className="field-group">
            <label htmlFor="invite-email" className="field-label">
              Email Address
            </label>
            <input
              id="invite-email"
              type="email"
              className="input"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoFocus
            />
          </div>
          <div className="field-group">
            <label htmlFor="invite-name" className="field-label">
              Full Name (for new accounts)
            </label>
            <input
              id="invite-name"
              className="input"
              placeholder="e.g., Jordan Lee"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label htmlFor="invite-password" className="field-label">
              Temporary Password (for new accounts, min 8 chars)
            </label>
            <input
              id="invite-password"
              type="password"
              className="input"
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label htmlFor="invite-role" className="field-label">
              Organization Role
            </label>
            <select
              id="invite-role"
              className="select"
              value={role}
              onChange={(e) => setRole(e.target.value as RoleType)}
            >
              <option value="analyst">analyst (read-only)</option>
              <option value="admin">admin (manage fleet & incidents)</option>
              {isOwner && <option value="owner">owner (full tenant control)</option>}
            </select>
          </div>

          {inviteErr && (
            <div role="alert" style={{ color: "#fca5a5", fontSize: "0.83rem" }}>
              {inviteErr}
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.6rem" }}>
            <button type="button" className="btn" onClick={() => setInviteOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Adding..." : "Add to Team"}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
