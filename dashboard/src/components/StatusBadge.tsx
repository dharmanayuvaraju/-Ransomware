import { AlertTriangle, CheckCircle2, Info, ShieldAlert, ShieldCheck, WifiOff } from "lucide-react";
import type { RiskLevelType } from "../api/types";

export function AgentStatusBadge({ status }: { status: "online" | "offline" | "alert" }) {
  if (status === "alert") {
    return (
      <span className="badge badge-alert">
        <ShieldAlert size={13} aria-hidden="true" />
        Alert
      </span>
    );
  }
  if (status === "offline") {
    return (
      <span className="badge badge-offline">
        <WifiOff size={13} aria-hidden="true" />
        Offline
      </span>
    );
  }
  return (
    <span className="badge badge-online">
      <CheckCircle2 size={13} aria-hidden="true" />
      Online
    </span>
  );
}

export function RiskLevelBadge({ level }: { level: RiskLevelType }) {
  if (level === "High") {
    return (
      <span className="badge badge-critical">
        <ShieldAlert size={13} aria-hidden="true" />
        High Risk
      </span>
    );
  }
  if (level === "Medium") {
    return (
      <span className="badge badge-medium">
        <AlertTriangle size={13} aria-hidden="true" />
        Medium Risk
      </span>
    );
  }
  return (
    <span className="badge badge-online">
      <ShieldCheck size={13} aria-hidden="true" />
      Low Risk
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: "low" | "medium" | "high" | "critical" }) {
  if (severity === "critical") {
    return (
      <span className="badge badge-critical">
        <ShieldAlert size={13} aria-hidden="true" />
        Critical
      </span>
    );
  }
  if (severity === "high") {
    return (
      <span className="badge badge-high">
        <AlertTriangle size={13} aria-hidden="true" />
        High
      </span>
    );
  }
  if (severity === "medium") {
    return (
      <span className="badge badge-medium">
        <AlertTriangle size={13} aria-hidden="true" />
        Medium
      </span>
    );
  }
  return (
    <span className="badge badge-low">
      <Info size={13} aria-hidden="true" />
      Low
    </span>
  );
}

export function IncidentStatusBadge({ status }: { status: "open" | "acknowledged" | "resolved" }) {
  if (status === "open") {
    return <span className="badge badge-alert">Open</span>;
  }
  if (status === "acknowledged") {
    return <span className="badge badge-medium">Acknowledged</span>;
  }
  return <span className="badge badge-online">Resolved</span>;
}
