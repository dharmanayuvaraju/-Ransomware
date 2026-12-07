import type {
  Agent,
  AgentCommand,
  AlertDeliveryLog,
  AuthResponse,
  EnrollmentKey,
  Incident,
  IncidentStatusType,
  ModelMetadata,
  NotificationSettings,
  OrganizationSummary,
  RoleType,
  SeverityType,
  StatsOverview,
  TeamMember,
  TelemetrySampleRecord,
  UserProfile,
} from "./types";

const API_BASE = "/api/v1";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
  orgId?: string | null
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (orgId) {
    headers.set("X-Organization-ID", orgId);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) {
        message = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore non-JSON error
    }
    throw new ApiError(res.status, message);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (email: string, password: string) =>
    request<AuthResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  signup: (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name: string;
  }) =>
    request<AuthResponse>("/auth/signup", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  me: (token: string) => request<UserProfile>("/auth/me", {}, token),

  listOrganizations: (token: string) =>
    request<OrganizationSummary[]>("/organizations", {}, token),

  createOrganization: (token: string, name: string) =>
    request<OrganizationSummary>(
      "/organizations",
      { method: "POST", body: JSON.stringify({ name }) },
      token
    ),

  listMembers: (token: string, orgId: string) =>
    request<TeamMember[]>("/organizations/members", {}, token, orgId),

  inviteMember: (
    token: string,
    orgId: string,
    payload: { email: string; full_name?: string; password?: string; role: RoleType }
  ) =>
    request<TeamMember>(
      "/organizations/members",
      { method: "POST", body: JSON.stringify(payload) },
      token,
      orgId
    ),

  updateMemberRole: (token: string, orgId: string, userId: string, role: RoleType) =>
    request<TeamMember>(
      `/organizations/members/${userId}`,
      { method: "PATCH", body: JSON.stringify({ role }) },
      token,
      orgId
    ),

  removeMember: (token: string, orgId: string, userId: string) =>
    request<void>(`/organizations/members/${userId}`, { method: "DELETE" }, token, orgId),

  getStats: (token: string, orgId: string, days = 7) =>
    request<StatsOverview>(`/stats?days=${days}`, {}, token, orgId),

  listTelemetry: (
    token: string,
    orgId: string,
    params: { window?: "1m" | "15m" | "1h"; agent_id?: string; limit?: number } = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.window) qs.set("window", params.window);
    if (params.agent_id) qs.set("agent_id", params.agent_id);
    if (params.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<TelemetrySampleRecord[]>(`/telemetry${suffix}`, {}, token, orgId);
  },

  listAgents: (token: string, orgId: string) =>
    request<Agent[]>("/agents", {}, token, orgId),

  resetAgentStatus: (token: string, orgId: string, agentId: string) =>
    request<Agent>(`/agents/${agentId}/reset-status`, { method: "POST" }, token, orgId),

  deleteAgent: (token: string, orgId: string, agentId: string) =>
    request<void>(`/agents/${agentId}`, { method: "DELETE" }, token, orgId),

  listEnrollmentKeys: (token: string, orgId: string) =>
    request<EnrollmentKey[]>("/enrollment-keys", {}, token, orgId),

  createEnrollmentKey: (token: string, orgId: string, label: string) =>
    request<EnrollmentKey>(
      "/enrollment-keys",
      { method: "POST", body: JSON.stringify({ label, expires_in_days: 30 }) },
      token,
      orgId
    ),

  revokeEnrollmentKey: (token: string, orgId: string, keyId: string) =>
    request<EnrollmentKey>(`/enrollment-keys/${keyId}/revoke`, { method: "POST" }, token, orgId),

  listIncidents: (
    token: string,
    orgId: string,
    filters: { agent_id?: string; severity?: string; risk_level?: string; status?: string; date_from?: string } = {}
  ) => {
    const params = new URLSearchParams();
    if (filters.agent_id) params.set("agent_id", filters.agent_id);
    if (filters.severity) params.set("severity", filters.severity);
    if (filters.risk_level) params.set("risk_level", filters.risk_level);
    if (filters.status) params.set("status", filters.status);
    if (filters.date_from) params.set("date_from", filters.date_from);
    const qs = params.toString() ? `?${params.toString()}` : "";
    return request<Incident[]>(`/incidents${qs}`, {}, token, orgId);
  },

  stopIncidentProcess: (token: string, orgId: string, incidentId: string, pid?: number) =>
    request<AgentCommand>(
      `/incidents/${incidentId}/stop-process`,
      { method: "POST", body: JSON.stringify(pid ? { pid } : {}) },
      token,
      orgId
    ),

  backupIncidentFolder: (token: string, orgId: string, incidentId: string) =>
    request<AgentCommand>(`/incidents/${incidentId}/backup`, { method: "POST" }, token, orgId),

  backupAgentFolder: (token: string, orgId: string, agentId: string) =>
    request<AgentCommand>(`/agents/${agentId}/backup`, { method: "POST" }, token, orgId),

  restoreAgentSandbox: (token: string, orgId: string, agentId: string) =>
    request<AgentCommand>(`/agents/${agentId}/restore-sandbox`, { method: "POST" }, token, orgId),

  fetchModelChartUrl: async (token: string, chart: "confusion-matrix" | "feature-importance") => {
    const res = await fetch(`${API_BASE}/models/${chart}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) throw new ApiError(res.status, `Failed to load ${chart} chart`);
    const blob = await res.blob();
    return URL.createObjectURL(blob);
  },

  listIncidentCommands: (token: string, orgId: string, incidentId: string) =>
    request<AgentCommand[]>(`/incidents/${incidentId}/commands`, {}, token, orgId),

  updateIncidentStatus: (
    token: string,
    orgId: string,
    incidentId: string,
    status: IncidentStatusType
  ) =>
    request<Incident>(
      `/incidents/${incidentId}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      token,
      orgId
    ),

  downloadIncidentsCsv: async (
    token: string,
    orgId: string,
    filters: { agent_id?: string; severity?: string; status?: string } = {}
  ) => {
    const params = new URLSearchParams();
    if (filters.agent_id) params.set("agent_id", filters.agent_id);
    if (filters.severity) params.set("severity", filters.severity);
    if (filters.status) params.set("status", filters.status);
    const qs = params.toString() ? `?${params.toString()}` : "";
    const res = await fetch(`${API_BASE}/incidents/export${qs}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        "X-Organization-ID": orgId,
      },
    });
    if (!res.ok) throw new ApiError(res.status, "CSV export failed");
    return res.blob();
  },

  getNotifications: (token: string, orgId: string) =>
    request<NotificationSettings>("/notifications", {}, token, orgId),

  updateNotifications: (
    token: string,
    orgId: string,
    payload: {
      email_enabled: boolean;
      email_recipients: string[];
      telegram_enabled: boolean;
      telegram_chat_id: string;
      telegram_bot_token_override?: string;
      min_severity: SeverityType;
    }
  ) =>
    request<NotificationSettings>(
      "/notifications",
      { method: "PUT", body: JSON.stringify(payload) },
      token,
      orgId
    ),

  sendTestAlert: (token: string, orgId: string) =>
    request<AlertDeliveryLog[]>("/notifications/test", { method: "POST" }, token, orgId),

  listAlertLogs: (token: string, orgId: string) =>
    request<AlertDeliveryLog[]>("/notifications/logs", {}, token, orgId),

  getModelMetadata: (token: string) =>
    request<ModelMetadata>("/models/latest", {}, token),
};
