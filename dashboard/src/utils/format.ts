import type { SeverityType } from "../api/types";

export interface UnifiedSeverity {
  key: SeverityType;
  label: "Low" | "Medium" | "High" | "Critical";
  rank: number;
}

const SEVERITY_LABELS: Record<SeverityType, UnifiedSeverity["label"]> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

const SEVERITY_RANKS: Record<SeverityType, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * Derive ONE canonical severity scale from the numeric risk score (0-100):
 * 0-39: Low, 40-69: Medium, 70-89: High, 90-100: Critical.
 */
export function severityFromScore(score: number | null | undefined, fallback?: string): UnifiedSeverity {
  if (typeof score === "number" && Number.isFinite(score)) {
    const clamped = Math.max(0, Math.min(100, Math.round(score)));
    const key: SeverityType =
      clamped >= 90 ? "critical" : clamped >= 70 ? "high" : clamped >= 40 ? "medium" : "low";
    return { key, label: SEVERITY_LABELS[key], rank: SEVERITY_RANKS[key] };
  }
  const normalized = (fallback || "low").toLowerCase() as SeverityType;
  const key: SeverityType = normalized in SEVERITY_LABELS ? normalized : "low";
  return { key, label: SEVERITY_LABELS[key], rank: SEVERITY_RANKS[key] };
}

export function normalizeUtcDate(iso: string | Date): Date {
  if (iso instanceof Date) return iso;
  const raw = iso.trim();
  const hasTz = /[zZ]|[+-]\d{2}:?\d{2}$/.test(raw);
  return new Date(hasTz ? raw : `${raw}Z`);
}

/**
 * Format a timestamp as compact relative time ("just now", "2m ago", "3h ago", "4d ago").
 */
export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = normalizeUtcDate(iso);
  if (Number.isNaN(date.getTime())) return "—";
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}h ago`;
  const diffDay = Math.floor(diffHour / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return date.toISOString().slice(0, 10);
}

/**
 * Local 24-hour ISO-like tooltip string: "2026-12-07 14:32:08 UTC+05:30".
 */
export function formatAbsoluteTime(iso: string | null | undefined): string {
  if (!iso) return "Unavailable";
  const d = normalizeUtcDate(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  const dateStr = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const timeStr = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const offsetMin = -d.getTimezoneOffset();
  const sign = offsetMin >= 0 ? "+" : "-";
  const absMin = Math.abs(offsetMin);
  const tz = `UTC${sign}${pad(Math.floor(absMin / 60))}:${pad(absMin % 60)}`;
  return `${dateStr} ${timeStr} ${tz}`;
}

export function formatShortClock(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = normalizeUtcDate(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/**
 * Middle-truncate long filesystem paths cleanly while keeping filename visible.
 */
export function truncatePathMiddle(path: string, maxLength = 42): string {
  if (!path || path.length <= maxLength) return path;
  const keepEnd = Math.min(22, Math.floor(maxLength * 0.55));
  const keepStart = Math.max(8, maxLength - keepEnd - 3);
  return `${path.slice(0, keepStart)}...${path.slice(-keepEnd)}`;
}

export function formatSecondsAge(iso: string | null | undefined): number {
  if (!iso) return Number.POSITIVE_INFINITY;
  const d = normalizeUtcDate(iso);
  if (Number.isNaN(d.getTime())) return Number.POSITIVE_INFINITY;
  return Math.max(0, (Date.now() - d.getTime()) / 1000);
}

export function formatProcessLabel(name: string | null | undefined, pid: number | null | undefined): string {
  if (!name) return "Unattributed";
  return pid ? `${name} · PID ${pid}` : name;
}
