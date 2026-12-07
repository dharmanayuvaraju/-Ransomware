import React from "react";

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`snl-skeleton ${className}`.trim()} aria-hidden="true" />;
}

export function SkeletonTable({ rows = 6 }: { rows?: number }) {
  return (
    <div className="snl-card snl-stack-md" aria-busy="true" aria-label="Loading data">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="snl-row-between">
          <Skeleton className="snl-skel-line-short" />
          <Skeleton className="snl-skel-line-short" />
        </div>
      ))}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="snl-empty">
      {icon && <div className="snl-empty-icon">{icon}</div>}
      <div className="snl-empty-title">{title}</div>
      {description && <div className="snl-empty-desc">{description}</div>}
      {action && <div>{action}</div>}
    </div>
  );
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="snl-kbd">{children}</kbd>;
}

export interface KeyValueItem {
  label: string;
  value: React.ReactNode;
}

export function KeyValue({ items }: { items: KeyValueItem[] }) {
  return (
    <dl className="snl-kv-list">
      {items.map((item) => (
        <div key={item.label} className="snl-kv-row">
          <dt className="snl-kv-label">{item.label}</dt>
          <dd className="snl-kv-value">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}
