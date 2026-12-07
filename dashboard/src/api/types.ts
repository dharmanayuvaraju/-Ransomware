export type RoleType = "owner" | "admin" | "analyst";
export type SeverityType = "low" | "medium" | "high" | "critical";
export type RiskLevelType = "Low" | "Medium" | "High";
export type IncidentStatusType = "open" | "acknowledged" | "resolved";
export type AgentStatusType = "online" | "offline" | "alert";

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  role: RoleType;
  created_at: string;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  organizations: OrganizationSummary[];
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface TeamMember {
  user_id: string;
  email: string;
  full_name: string;
  role: RoleType;
  joined_at: string;
}

export interface EnrollmentKey {
  id: string;
  label: string;
  key_prefix: string;
  revoked: boolean;
  used_count: number;
  expires_at: string | null;
  created_at: string;
  raw_key?: string;
}

export interface Agent {
  id: string;
  organization_id: string;
  hostname: string;
  os: string;
  agent_version: string;
  model_version: string;
  watched_path: string;
  api_key_prefix: string;
  status: AgentStatusType;
  last_heartbeat_at: string;
  created_at: string;
  open_incidents: number;
}

export interface AgentCommand {
  id: string;
  incident_id: string | null;
  command_type: string;
  target_pid: number;
  target_process_name: string | null;
  status: "pending" | "executed" | "failed";
  result_message: string;
  created_at: string;
  executed_at: string | null;
}

export interface Incident {
  id: string;
  organization_id: string;
  agent_id: string;
  hostname: string;
  title: string;
  severity: SeverityType;
  risk_level: RiskLevelType;
  status: IncidentStatusType;
  detection_layer: "rule" | "ml" | "both";
  rule_reasons: string[];
  ml_probability: number;
  risk_score: number;
  model_version: string;
  process_name: string | null;
  process_pid: number | null;
  detected_processes: Array<{ name: string; pid: number; event_count?: number }>;
  features: {
    events_per_sec?: number;
    renames_per_sec?: number;
    avg_entropy?: number;
    new_file_rate?: number;
    extension_change_rate?: number;
    ransom_note_count?: number;
    ransom_note_files?: string[];
    ransom_note_folders?: string[];
    total_events?: number;
  };
  affected_files: string[];
  response_actions: {
    folder_locked?: boolean;
    backup_created?: boolean;
    backup_dir?: string;
    files_backed_up?: number;
    files_locked?: number;
    process_stopped?: boolean;
    stopped_pid?: number;
    stop_result?: string;
    actions_taken?: string[];
  };
  attack_started_at: string | null;
  detected_at: string;
  mtta_seconds: number;
  resolved_at: string | null;
}

export interface StatsOverview {
  total_agents: number;
  online_agents: number;
  offline_agents: number;
  alert_agents: number;
  total_incidents: number;
  open_incidents: number;
  critical_incidents: number;
  mean_time_to_alert_seconds: number;
  fleet_risk_score: number;
  fleet_risk_level: RiskLevelType;
  incidents_over_time: Array<{
    bucket: string;
    count: number;
    critical_count: number;
  }>;
  top_affected_machines: Array<{
    agent_id: string;
    hostname: string;
    incident_count: number;
    last_incident_at: string;
  }>;
  layer_breakdown: {
    rule: number;
    ml: number;
    both: number;
  };
}

export interface NotificationSettings {
  email_enabled: boolean;
  email_recipients: string[];
  telegram_enabled: boolean;
  telegram_chat_id: string;
  has_bot_token_override: boolean;
  min_severity: SeverityType;
  smtp_server_configured: boolean;
  telegram_server_configured: boolean;
}

export interface AlertDeliveryLog {
  id: string;
  incident_id: string | null;
  channel: string;
  recipient: string;
  status: string;
  detail: string;
  created_at: string;
}

export interface ModelMetadata {
  version: string;
  algorithm: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  confusion_matrix: number[][];
  cv_folds: number;
  cv_metrics: Record<string, { mean: number; std: number }>;
  train_samples: number;
  test_samples: number;
  features: string[];
  feature_importances: Record<string, number>;
  trained_at: string;
}

export interface LiveTelemetryPoint {
  time: string;
  recorded_at?: string;
  events_per_sec: number;
  renames_per_sec: number;
  avg_entropy: number;
  risk_score?: number;
  risk_level: RiskLevelType;
  hostname?: string;
}

export interface TelemetrySampleRecord {
  id: string;
  agent_id: string;
  hostname: string;
  recorded_at: string;
  events_per_sec: number;
  renames_per_sec: number;
  avg_entropy: number;
  new_file_rate: number;
  extension_change_rate: number;
  ransom_note_count: number;
  process_name: string | null;
  process_pid: number | null;
  ml_probability: number;
  risk_score: number;
  risk_level: RiskLevelType;
  is_ransomware: boolean;
}

export interface LiveEvent {
  id: string;
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}
