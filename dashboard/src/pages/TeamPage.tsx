import React, { useCallback, useEffect, useState } from "react";
import { Shield, Trash2, UserPlus } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { RoleType, TeamMember } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  Dialog,
  IconButton,
  RelativeTime,
  Select,
  SkeletonTable,
  type ColumnDef,
} from "../ui";

const ROLE_MATRIX = [
  { capability: "View telemetry, machines & incidents", owner: true, admin: true, analyst: true },
  { capability: "Acknowledge & resolve incidents", owner: true, admin: true, analyst: false },
  { capability: "Stop remote process & backup folder", owner: true, admin: true, analyst: false },
  { capability: "Create / revoke enrollment keys", owner: true, admin: true, analyst: false },
  { capability: "Manage team roles & members", owner: true, admin: false, analyst: false },
];

export function TeamPage() {
  const { token, activeOrg, user, isOwner } = useAuth();
  const { notify } = useLiveEvents();

  const [members, setMembers] = useState<TeamMember[]>([]);
  const [loading, setLoading] = useState(true);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("SentinelDemo!2026");
  const [role, setRole] = useState<RoleType>("analyst");
  const [submitting, setSubmitting] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState<TeamMember | null>(null);
  const [busy, setBusy] = useState(false);

  const loadMembers = useCallback(async () => {
    if (!token || !activeOrg) return;
    try {
      const list = await api.listMembers(token, activeOrg.id);
      setMembers(list);
    } catch (err) {
      notify("Failed to load team", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, notify]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !activeOrg) return;
    setSubmitting(true);
    try {
      const added = await api.inviteMember(token, activeOrg.id, {
        email,
        full_name: fullName || undefined,
        password: password || undefined,
        role,
      });
      setMembers((prev) => [...prev, added]);
      setEmail("");
      setFullName("");
      setInviteOpen(false);
      notify("Member added", `${added.email} (${added.role})`);
    } catch (err) {
      notify("Invite failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setSubmitting(false);
    }
  };

  const handleRoleChange = async (member: TeamMember, nextRole: RoleType) => {
    if (!token || !activeOrg) return;
    try {
      const updated = await api.updateMemberRole(token, activeOrg.id, member.user_id, nextRole);
      setMembers((prev) => prev.map((m) => (m.user_id === updated.user_id ? updated : m)));
      notify("Role updated", `${member.email} -> ${nextRole}`);
    } catch (err) {
      notify("Role update failed", err instanceof ApiError ? err.message : "Error", true);
    }
  };

  const columns: ColumnDef<TeamMember>[] = [
    {
      key: "member",
      header: "Operator",
      render: (m) => (
        <div className="snl-stack-xs">
          <span className="snl-text-sm snl-fw-medium">
            {m.full_name} {m.user_id === user?.id ? <Badge>You</Badge> : null}
          </span>
          <span className="mono snl-text-xs snl-muted">{m.email}</span>
        </div>
      ),
    },
    {
      key: "role",
      header: "Role",
      render: (m) =>
        isOwner && m.user_id !== user?.id ? (
          <Select
            ariaLabel={`Role for ${m.email}`}
            value={m.role}
            onValueChange={(v) => void handleRoleChange(m, v as RoleType)}
            options={[
              { value: "owner", label: "Owner" },
              { value: "admin", label: "Admin" },
              { value: "analyst", label: "Analyst" },
            ]}
          />
        ) : (
          <Badge tone={m.role === "owner" ? "accent" : m.role === "admin" ? "ok" : "neutral"}>
            {m.role}
          </Badge>
        ),
    },
    {
      key: "joined",
      header: "Joined",
      render: (m) => <RelativeTime value={m.joined_at} className="snl-text-xs snl-muted" />,
    },
    {
      key: "actions",
      header: "",
      render: (m) =>
        isOwner && m.user_id !== user?.id ? (
          <IconButton
            size="sm"
            variant="danger"
            aria-label={`Remove ${m.email}`}
            onClick={() => setConfirmRemove(m)}
          >
            <Trash2 size={14} strokeWidth={1.5} />
          </IconButton>
        ) : null,
    },
  ];

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Team</h1>
          <p className="snl-page-subtitle">
            Manage operator membership and tenant role-based access control for {activeOrg?.name}.
          </p>
        </div>
        {isOwner && (
          <div className="snl-page-actions">
            <Button variant="primary" onClick={() => setInviteOpen(true)}>
              <UserPlus size={15} strokeWidth={1.75} />
              <span>Add operator</span>
            </Button>
          </div>
        )}
      </div>

      {loading ? (
        <SkeletonTable rows={4} />
      ) : (
        <DataTable data={members} columns={columns} rowKey={(m) => m.user_id} />
      )}

      <Card
        title="RBAC Permissions Matrix"
        meta="Tenant capabilities enforced on every server endpoint"
        actions={<Shield size={16} strokeWidth={1.5} className="snl-faint" />}
      >
        <div className="snl-table-scroll">
          <table className="snl-table is-compact">
            <thead>
              <tr>
                <th>Capability</th>
                <th>Owner</th>
                <th>Admin</th>
                <th>Analyst</th>
              </tr>
            </thead>
            <tbody>
              {ROLE_MATRIX.map((row) => (
                <tr key={row.capability}>
                  <td>{row.capability}</td>
                  <td>{row.owner ? <Badge tone="ok">Allow</Badge> : <span className="snl-faint">—</span>}</td>
                  <td>{row.admin ? <Badge tone="ok">Allow</Badge> : <span className="snl-faint">—</span>}</td>
                  <td>{row.analyst ? <Badge tone="ok">Allow</Badge> : <span className="snl-faint">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Dialog
        open={inviteOpen}
        onOpenChange={setInviteOpen}
        title="Add team operator"
        description="Assign an existing Sentinel user or provision credentials for this organization."
      >
        <form onSubmit={handleInvite} className="snl-stack-md">
          <div className="snl-field">
            <label htmlFor="invite-email" className="snl-label">
              Email address
            </label>
            <input
              id="invite-email"
              type="email"
              required
              className="snl-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst2@acme.demo"
            />
          </div>
          <div className="snl-split-2">
            <div className="snl-field">
              <label htmlFor="invite-name" className="snl-label">
                Full name
              </label>
              <input
                id="invite-name"
                className="snl-input"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Jordan Blake"
              />
            </div>
            <div className="snl-field">
              <label className="snl-label">Role</label>
              <Select
                ariaLabel="Operator role"
                value={role}
                onValueChange={(v) => setRole(v as RoleType)}
                options={[
                  { value: "analyst", label: "Analyst (read-only)" },
                  { value: "admin", label: "Admin" },
                  { value: "owner", label: "Owner" },
                ]}
              />
            </div>
          </div>
          <div className="snl-field">
            <label htmlFor="invite-pass" className="snl-label">
              Initial password (for new users)
            </label>
            <input
              id="invite-pass"
              type="password"
              className="snl-input"
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <div className="snl-row-between">
            <span />
            <div className="snl-row">
              <Button variant="ghost" onClick={() => setInviteOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={submitting}>
                Add member
              </Button>
            </div>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmRemove)}
        onOpenChange={(open) => {
          if (!open) setConfirmRemove(null);
        }}
        title={`Remove ${confirmRemove?.email}?`}
        description="Revokes this user's membership and access to this organization immediately."
        confirmLabel="Remove member"
        loading={busy}
        onConfirm={async () => {
          if (!token || !activeOrg || !confirmRemove) return;
          setBusy(true);
          try {
            await api.removeMember(token, activeOrg.id, confirmRemove.user_id);
            setMembers((prev) => prev.filter((m) => m.user_id !== confirmRemove.user_id));
            notify("Member removed", confirmRemove.email);
          } catch (err) {
            notify("Remove failed", err instanceof ApiError ? err.message : "Error", true);
          } finally {
            setBusy(false);
            setConfirmRemove(null);
          }
        }}
      />
    </div>
  );
}
