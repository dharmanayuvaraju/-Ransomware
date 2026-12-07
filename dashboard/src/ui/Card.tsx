import React, { useEffect, useRef, useState } from "react";

export function Card({
  title,
  meta,
  actions,
  raised = false,
  interactive = false,
  className = "",
  children,
  onClick,
}: {
  title?: React.ReactNode;
  meta?: React.ReactNode;
  actions?: React.ReactNode;
  raised?: boolean;
  interactive?: boolean;
  className?: string;
  children: React.ReactNode;
  onClick?: () => void;
}) {
  const classes = [
    "snl-card",
    raised ? "snl-card-raised" : "",
    interactive ? "snl-card-interactive" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <section className={classes} onClick={onClick}>
      {(title || meta || actions) && (
        <header className="snl-card-header">
          <div className="snl-stack-xs">
            {title && <h2 className="snl-card-title">{title}</h2>}
            {meta && <div className="snl-card-meta">{meta}</div>}
          </div>
          {actions && <div className="snl-row">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

/**
 * Animates a numeric value from 0 -> target over 300ms ONLY on initial mount.
 */
export function useFirstLoadCountUp(target: number, decimals = 0): string {
  const hasAnimatedRef = useRef(false);
  const [display, setDisplay] = useState<number>(target);

  useEffect(() => {
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (hasAnimatedRef.current || prefersReduced) {
      setDisplay(target);
      return;
    }

    if (!Number.isFinite(target) || target === 0) {
      setDisplay(target);
      return;
    }

    hasAnimatedRef.current = true;
    const duration = 300;
    const start = performance.now();
    let raf = 0;

    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(target * eased);
      if (progress < 1) {
        raf = requestAnimationFrame(tick);
      } else {
        setDisplay(target);
      }
    };

    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target]);

  if (!Number.isFinite(display)) return "0";
  return decimals > 0 ? display.toFixed(decimals) : String(Math.round(display));
}

function Sparkline({
  points,
  color = "#4CC3D9",
}: {
  points: number[];
  color?: string;
}) {
  if (!points.length) return null;
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const span = max - min || 1;
  const w = 72;
  const h = 24;
  const step = points.length > 1 ? w / (points.length - 1) : w;

  const coords = points
    .map((val, idx) => {
      const x = +(idx * step).toFixed(1);
      const y = +(h - 3 - ((val - min) / span) * (h - 6)).toFixed(1);
      return `${x},${y}`;
    })
    .join(" ");

  return (
    <svg className="snl-sparkline" viewBox={`0 0 ${w} ${h}`} aria-hidden="true">
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={coords}
      />
    </svg>
  );
}

export function StatCard({
  label,
  value,
  decimals = 0,
  suffix = "",
  sub,
  badge,
  sparkline,
  sparkColor,
}: {
  label: string;
  value: number;
  decimals?: number;
  suffix?: string;
  sub?: React.ReactNode;
  badge?: React.ReactNode;
  sparkline?: number[];
  sparkColor?: string;
}) {
  const animated = useFirstLoadCountUp(value, decimals);
  return (
    <div className="snl-stat-card">
      <div className="snl-stat-top">
        <span className="snl-stat-label">{label}</span>
        {badge}
      </div>
      <div className="snl-stat-main">
        <div className="snl-stat-value">
          {animated}
          {suffix}
        </div>
        {sparkline && sparkline.length > 1 && <Sparkline points={sparkline} color={sparkColor} />}
      </div>
      {sub && <div className="snl-stat-sub">{sub}</div>}
    </div>
  );
}
