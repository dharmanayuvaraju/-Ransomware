import React from "react";
import { severityFromScore } from "../utils/format";

export type BadgeTone = "neutral" | "critical" | "high" | "medium" | "low" | "ok" | "accent";

export function Badge({
  tone = "neutral",
  dot = false,
  pulse = false,
  children,
  className = "",
}: {
  tone?: BadgeTone;
  dot?: boolean;
  pulse?: boolean;
  children: React.ReactNode;
  className?: string;
}) {
  const toneClass = tone === "neutral" ? "" : `snl-badge-${tone}`;
  return (
    <span className={`snl-badge ${toneClass} ${className}`.trim()}>
      {dot && <span className={`snl-dot ${pulse ? "snl-dot-pulse" : ""}`.trim()} aria-hidden="true" />}
      {children}
    </span>
  );
}

export function StatusDot({
  tone = "muted",
  pulse = false,
}: {
  tone?: "ok" | "critical" | "high" | "medium" | "muted";
  pulse?: boolean;
}) {
  return (
    <span
      className={`snl-dot snl-dot-${tone} ${pulse ? "snl-dot-pulse" : ""}`.trim()}
      aria-hidden="true"
    />
  );
}

export function SeverityBadge({
  score,
  fallbackSeverity,
  showScore = false,
}: {
  score?: number | null;
  fallbackSeverity?: string;
  showScore?: boolean;
}) {
  const sev = severityFromScore(score, fallbackSeverity);
  return (
    <span className="snl-row">
      <Badge tone={sev.key} dot pulse={sev.key === "critical"}>
        {sev.label}
      </Badge>
      {showScore && typeof score === "number" && (
        <span className="mono snl-text-xs snl-muted">{score}/100</span>
      )}
    </span>
  );
}
