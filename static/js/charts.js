const SVG_NS = "http://www.w3.org/2000/svg";

function svgNode(tag, attrs = {}, textContent = null) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  if (textContent !== null) {
    el.textContent = textContent;
  }
  return el;
}

/**
 * Hand-built SVG risk score timeline:
 * - 1.5px polyline, zero area fill, zero gradients
 * - Dashed thresholds at 35 (ochre) and 70 (vermilion) with direct labels
 * - Pinned point annotations ("detected", "locked", "restored") with leader lines
 */
export function renderRiskTimeline(svgEl, telemetry) {
  if (!svgEl) return;
  const points = Array.isArray(telemetry) && telemetry.length > 0
    ? telemetry
    : [{ ts: "", score: 0, risk_level: "Low", annotation: null }];

  const width = 760;
  const height = 240;
  const pad = { top: 28, right: 64, bottom: 26, left: 36 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const yFor = (score) => {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    return pad.top + plotH - (clamped / 100) * plotH;
  };

  const count = points.length;
  const xFor = (idx) => {
    if (count <= 1) return pad.left + plotW;
    return pad.left + (idx / (count - 1)) * plotW;
  };

  svgEl.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svgEl.replaceChildren();

  // Baseline 0 and 100 thin hairlines
  svgEl.appendChild(
    svgNode("line", {
      x1: pad.left,
      y1: yFor(0),
      x2: pad.left + plotW,
      y2: yFor(0),
      stroke: "var(--rule-strong)",
      "stroke-width": 1,
    })
  );
  svgEl.appendChild(
    svgNode("line", {
      x1: pad.left,
      y1: yFor(100),
      x2: pad.left + plotW,
      y2: yFor(100),
      stroke: "var(--rule)",
      "stroke-width": 1,
    })
  );

  // Dashed thresholds: 35 (ochre) & 70 (vermilion) with direct labels
  const thresholds = [
    { val: 35, label: "35 MED", color: "var(--signal-medium)" },
    { val: 70, label: "70 HIGH", color: "var(--signal-high)" },
  ];

  for (const t of thresholds) {
    const y = yFor(t.val);
    svgEl.appendChild(
      svgNode("line", {
        x1: pad.left,
        y1: y,
        x2: pad.left + plotW,
        y2: y,
        stroke: t.color,
        "stroke-width": 1,
        "stroke-dasharray": "4 4",
      })
    );
    svgEl.appendChild(
      svgNode(
        "text",
        {
          x: pad.left - 6,
          y: y + 3,
          "text-anchor": "end",
          fill: t.color,
          "font-family": "var(--font-mono)",
          "font-size": "9.5",
          "font-weight": "600",
        },
        String(t.val)
      )
    );
    svgEl.appendChild(
      svgNode(
        "text",
        {
          x: pad.left + plotW + 6,
          y: y + 3,
          fill: t.color,
          "font-family": "var(--font-mono)",
          "font-size": "9.5",
          "font-weight": "600",
        },
        t.label
      )
    );
  }

  // Axis extremes
  svgEl.appendChild(
    svgNode(
      "text",
      {
        x: pad.left - 6,
        y: yFor(0) + 3,
        "text-anchor": "end",
        fill: "var(--ink-faint)",
        "font-family": "var(--font-mono)",
        "font-size": "9.5",
      },
      "0"
    )
  );
  svgEl.appendChild(
    svgNode(
      "text",
      {
        x: pad.left - 6,
        y: yFor(100) + 3,
        "text-anchor": "end",
        fill: "var(--ink-faint)",
        "font-family": "var(--font-mono)",
        "font-size": "9.5",
      },
      "100"
    )
  );

  // Polyline path (1.5px stroke, no fill, no gradient)
  const coords = points.map((pt, i) => [xFor(i), yFor(pt.score)]);
  const d = coords
    .map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`)
    .join(" ");

  const latestScore = Number(points[points.length - 1]?.score || 0);
  const strokeColor =
    latestScore >= 70
      ? "var(--signal-high)"
      : latestScore >= 35
      ? "var(--signal-medium)"
      : "var(--ink)";

  svgEl.appendChild(
    svgNode("path", {
      d,
      fill: "none",
      stroke: strokeColor,
      "stroke-width": 1.5,
      "stroke-linejoin": "round",
      "stroke-linecap": "round",
    })
  );

  // Pinned event annotations ("detected", "locked", "restored") with leader lines
  let lastAnnotX = -100;
  let lastLabel = "";
  let flipBelow = false;
  points.forEach((pt, idx) => {
    if (!pt.annotation) return;
    const x = xFor(idx);
    const y = yFor(pt.score);
    const labelText = String(pt.annotation).toLowerCase();
    // Skip repeated identical labels stacked within 48px horizontally
    if (labelText === lastLabel && x - lastAnnotX < 48) {
      return;
    }
    const color =
      labelText === "detected"
        ? "var(--signal-high)"
        : labelText === "locked"
        ? "var(--signal-medium)"
        : "var(--signal-low)";

    const nearPrev = x - lastAnnotX < 56;
    const placeBelow = nearPrev ? !flipBelow : y < pad.top + 32;
    flipBelow = placeBelow;
    const leaderY = placeBelow ? Math.min(height - 14, y + 24) : Math.max(12, y - 22);
    lastAnnotX = x;
    lastLabel = labelText;

    svgEl.appendChild(
      svgNode("line", {
        x1: x,
        y1: y,
        x2: x,
        y2: leaderY + (placeBelow ? -8 : 6),
        stroke: color,
        "stroke-width": 1,
      })
    );
    svgEl.appendChild(
      svgNode("circle", {
        cx: x,
        cy: y,
        r: 3.2,
        fill: color,
      })
    );
    svgEl.appendChild(
      svgNode(
        "text",
        {
          x,
          y: leaderY,
          "text-anchor": x > pad.left + plotW - 45 ? "end" : x < pad.left + 35 ? "start" : "middle",
          fill: color,
          "font-family": "var(--font-mono)",
          "font-size": "10",
          "font-weight": "600",
        },
        labelText
      )
    );
  });

  // Direct label on latest point
  const [lx, ly] = coords[coords.length - 1];
  svgEl.appendChild(
    svgNode("circle", {
      cx: lx,
      cy: ly,
      r: 3.5,
      fill: strokeColor,
    })
  );
  svgEl.appendChild(
    svgNode(
      "text",
      {
        x: lx + 8,
        y: Math.max(pad.top + 8, Math.min(yFor(0) - 2, ly + 4)),
        fill: strokeColor,
        "font-family": "var(--font-mono)",
        "font-size": "11",
        "font-weight": "700",
      },
      `${latestScore}`
    )
  );

  // Start & end time labels along x axis
  const firstTs = points[0]?.ts ? formatShortClock(points[0].ts) : "";
  const lastTs = points[points.length - 1]?.ts ? formatShortClock(points[points.length - 1].ts) : "now";
  svgEl.appendChild(
    svgNode(
      "text",
      {
        x: pad.left,
        y: height - 6,
        fill: "var(--ink-faint)",
        "font-family": "var(--font-mono)",
        "font-size": "9.5",
      },
      firstTs
    )
  );
  svgEl.appendChild(
    svgNode(
      "text",
      {
        x: pad.left + plotW,
        y: height - 6,
        "text-anchor": "end",
        fill: "var(--ink-faint)",
        "font-family": "var(--font-mono)",
        "font-size": "9.5",
      },
      lastTs
    )
  );
}

function formatShortClock(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

/**
 * Native typographic 2x2 Confusion Matrix (no static PNG).
 */
export function renderConfusionMatrix(containerEl, matrix) {
  if (!containerEl) return;
  if (!Array.isArray(matrix) || matrix.length !== 2) {
    containerEl.innerHTML = `<div class="empty-line">Confusion matrix not available.</div>`;
    return;
  }

  const [[tn, fp], [fn, tp]] = matrix;
  const benignTotal = tn + fp || 1;
  const attackTotal = fn + tp || 1;

  containerEl.innerHTML = `
    <div class="matrix-grid" role="table" aria-label="Confusion matrix">
      <div class="matrix-cell matrix-head" role="columnheader">Actual \\ Pred</div>
      <div class="matrix-cell matrix-head" role="columnheader">Pred Benign</div>
      <div class="matrix-cell matrix-head" role="columnheader">Pred Attack</div>

      <div class="matrix-cell matrix-head" role="rowheader">Actual Benign</div>
      <div class="matrix-cell is-diag" role="cell">
        <div class="matrix-num">${tn}</div>
        <div class="stat-sub">True negative (${((tn / benignTotal) * 100).toFixed(1)}%)</div>
      </div>
      <div class="matrix-cell ${fp > 0 ? "is-err" : ""}" role="cell">
        <div class="matrix-num">${fp}</div>
        <div class="stat-sub">False positive (${((fp / benignTotal) * 100).toFixed(1)}%)</div>
      </div>

      <div class="matrix-cell matrix-head" role="rowheader">Actual Attack</div>
      <div class="matrix-cell ${fn > 0 ? "is-err" : ""}" role="cell">
        <div class="matrix-num">${fn}</div>
        <div class="stat-sub">False negative (${((fn / attackTotal) * 100).toFixed(1)}%)</div>
      </div>
      <div class="matrix-cell is-diag" role="cell">
        <div class="matrix-num">${tp}</div>
        <div class="stat-sub">True positive (${((tp / attackTotal) * 100).toFixed(1)}%)</div>
      </div>
    </div>
  `;
}

/**
 * Native horizontal bars for feature importance with direct % labels.
 */
export function renderFeatureImportances(containerEl, importances) {
  if (!containerEl) return;
  if (!importances || typeof importances !== "object") {
    containerEl.innerHTML = `<div class="empty-line">Feature importances not available.</div>`;
    return;
  }

  const entries = Object.entries(importances).sort((a, b) => Number(b[1]) - Number(a[1]));
  const maxVal = entries.length ? Math.max(...entries.map(([, v]) => Number(v)), 0.01) : 1;

  containerEl.innerHTML = `<div class="importance-list">${entries
    .map(([name, val]) => {
      const pct = (Number(val) * 100).toFixed(1);
      const widthPct = Math.max(4, Math.round((Number(val) / maxVal) * 100));
      return `
        <div class="importance-row">
          <span class="mono" style="font-size:12px;">${escapeHtml(name)}</span>
          <div class="importance-track" aria-hidden="true">
            <div class="importance-fill" style="width:${widthPct}%"></div>
          </div>
          <span class="mono" style="text-align:right;font-size:12px;">${pct}%</span>
        </div>
      `;
    })
    .join("")}</div>`;
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
