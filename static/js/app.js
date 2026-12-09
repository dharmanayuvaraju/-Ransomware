import {
  escapeHtml,
  renderConfusionMatrix,
  renderFeatureImportances,
  renderRiskTimeline,
} from "/static/js/charts.js";

const state = {
  view: "live",
  status: null,
  telemetry: [],
  events: [],
  incidents: [],
  activity: [],
  metrics: null,
  searchQuery: "",
  lastActionNote: "",
  busyAction: false,
  lastReturnFocus: null,
  rafIds: {},
  displayedNums: {
    protected: 0,
    affected: 0,
    score: 0,
    today: 0,
  },
};

const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const els = {
  tickerHost: document.getElementById("ticker-host"),
  tickerUptime: document.getElementById("ticker-uptime"),
  tickerModel: document.getElementById("ticker-model"),
  tickerSnapshot: document.getElementById("ticker-snapshot"),
  tickerDot: document.getElementById("ticker-dot"),
  watchedScope: document.getElementById("watched-scope"),

  themeToggle: document.getElementById("btn-theme"),
  askBtn: document.getElementById("btn-ask"),
  shortcutsBtn: document.getElementById("btn-shortcuts"),

  railBtns: Array.from(document.querySelectorAll(".rail-btn")),
  railIncidentCount: document.getElementById("rail-incident-count"),
  views: {
    live: document.getElementById("view-live"),
    incidents: document.getElementById("view-incidents"),
    model: document.getElementById("view-model"),
  },

  situationBand: document.getElementById("situation-band"),
  situationBadge: document.getElementById("situation-badge"),
  situationTimer: document.getElementById("situation-timer"),
  situationTitle: document.getElementById("situation-title"),
  containmentSteps: document.getElementById("containment-steps"),
  numProtected: document.getElementById("num-protected"),
  numAffected: document.getElementById("num-affected"),
  numScore: document.getElementById("num-score"),
  numRiskLabel: document.getElementById("num-risk-label"),
  numToday: document.getElementById("num-today"),
  numAllTime: document.getElementById("num-all-time"),

  timelineSvg: document.getElementById("risk-timeline-svg"),
  timelineRangeMeta: document.getElementById("timeline-meta"),
  featEvents: document.getElementById("feat-events"),
  featRenames: document.getElementById("feat-renames"),
  featEntropy: document.getElementById("feat-entropy"),
  featExt: document.getElementById("feat-ext"),
  recentActivityList: document.getElementById("recent-activity-list"),
  recentActivityMeta: document.getElementById("recent-activity-meta"),

  honeypotSummary: document.getElementById("honeypot-summary"),
  honeypotLastTouched: document.getElementById("honeypot-last-touched"),
  honeypotList: document.getElementById("honeypot-list"),

  containmentMeta: document.getElementById("containment-meta"),
  reportLatestBtn: document.getElementById("btn-report-latest"),
  actionStatusNote: document.getElementById("action-status-note"),

  btnSimulate: document.getElementById("btn-simulate"),
  btnNormal: document.getElementById("btn-normal"),
  btnKill: document.getElementById("btn-kill"),
  btnRestore: document.getElementById("btn-restore"),
  btnReset: document.getElementById("btn-reset"),

  searchInput: document.getElementById("table-search"),
  liveEventsBody: document.getElementById("live-events-body"),
  liveIncidentsCount: document.getElementById("live-events-meta"),

  incidentsBody: document.getElementById("incidents-body"),
  incidentsSearchInput: document.getElementById("incidents-search"),
  incidentsCountMeta: document.getElementById("incidents-meta"),

  modelVersionMeta: document.getElementById("model-version-meta"),
  metricAcc: document.getElementById("metric-acc"),
  metricAccCv: document.getElementById("metric-acc-cv"),
  metricPrec: document.getElementById("metric-prec"),
  metricPrecCv: document.getElementById("metric-prec-cv"),
  metricRec: document.getElementById("metric-rec"),
  metricRecCv: document.getElementById("metric-rec-cv"),
  metricF1: document.getElementById("metric-f1"),
  metricF1Cv: document.getElementById("metric-f1-cv"),
  confusionWrap: document.getElementById("confusion-matrix-wrap"),
  importanceWrap: document.getElementById("feature-importance-wrap"),
  modelDatasetMeta: document.getElementById("model-dataset-meta"),

  drawer: document.getElementById("assistant-drawer"),
  drawerClose: document.getElementById("btn-drawer-close"),
  drawerMessages: document.getElementById("drawer-messages"),
  drawerForm: document.getElementById("drawer-form"),
  drawerInput: document.getElementById("drawer-input"),
  drawerChips: Array.from(document.querySelectorAll(".chip-btn")),

  shortcutsModal: document.getElementById("shortcuts-modal"),
  shortcutsClose: document.getElementById("btn-shortcuts-close"),
};

function formatDuration(totalSeconds) {
  const sec = Math.max(0, Math.floor(Number(totalSeconds) || 0));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${String(h).padStart(2, "0")}h ${String(m).padStart(2, "0")}m ${String(s).padStart(2, "0")}s`;
}

function formatClock(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || "--:--:--";
  return d.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatElapsedSince(iso) {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "";
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  const m = Math.floor(diff / 60);
  const s = diff % 60;
  return `+${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function animateNumber(el, key, target) {
  if (!el) return;
  if (state.rafIds[key]) {
    cancelAnimationFrame(state.rafIds[key]);
    state.rafIds[key] = null;
  }
  const end = Math.max(0, Math.round(Number(target) || 0));
  const start = Math.max(0, Number(state.displayedNums[key] ?? end) || 0);
  if (REDUCED_MOTION || start === end) {
    state.displayedNums[key] = end;
    el.textContent = String(end);
    return;
  }
  const duration = 240;
  let t0 = null;
  const step = (now) => {
    if (t0 === null) t0 = now;
    const p = Math.max(0, Math.min(1, (now - t0) / duration));
    const val = Math.max(0, Math.round(start + (end - start) * p));
    state.displayedNums[key] = val;
    el.textContent = String(val);
    if (p < 1) {
      state.rafIds[key] = requestAnimationFrame(step);
    } else {
      state.rafIds[key] = null;
      state.displayedNums[key] = end;
      el.textContent = String(end);
    }
  };
  state.rafIds[key] = requestAnimationFrame(step);
}

function setView(viewName) {
  state.view = viewName;
  for (const [k, panel] of Object.entries(els.views)) {
    if (!panel) continue;
    panel.hidden = k !== viewName;
  }
  for (const btn of els.railBtns) {
    const active = btn.dataset.view === viewName;
    if (active) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  }
}

function applyTheme(theme) {
  const dark = theme === "dark";
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", dark ? "dark light" : "light dark");
  }
  localStorage.setItem("sentinel-theme", dark ? "dark" : "light");
  if (els.themeToggle) {
    els.themeToggle.textContent = dark ? "Paper light" : "Night shift";
    els.themeToggle.setAttribute("aria-pressed", dark ? "true" : "false");
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(current === "dark" ? "light" : "dark");
}

function openDialog(dlg) {
  if (!dlg || dlg.open) return;
  state.lastReturnFocus = document.activeElement;
  dlg.showModal();
}

function closeDialog(dlg) {
  if (!dlg || !dlg.open) return;
  dlg.close();
}

function wireDialog(dlg, closeBtn) {
  if (!dlg) return;
  if (closeBtn) {
    closeBtn.addEventListener("click", () => closeDialog(dlg));
  }
  dlg.addEventListener("click", (ev) => {
    const rect = dlg.getBoundingClientRect();
    const inside =
      ev.clientX >= rect.left &&
      ev.clientX <= rect.right &&
      ev.clientY >= rect.top &&
      ev.clientY <= rect.bottom;
    if (!inside) {
      closeDialog(dlg);
    }
  });
  dlg.addEventListener("close", () => {
    if (state.lastReturnFocus && typeof state.lastReturnFocus.focus === "function") {
      state.lastReturnFocus.focus();
      state.lastReturnFocus = null;
    }
  });
}

function renderStatus(status) {
  if (!status) return;
  state.status = status;

  // Ticker
  if (els.tickerHost) els.tickerHost.textContent = status.hostname || "localhost";
  if (els.tickerUptime) els.tickerUptime.textContent = formatDuration(status.uptime_seconds);
  if (els.tickerModel) els.tickerModel.textContent = status.model_version || "v1.0.0";
  if (els.tickerSnapshot) {
    els.tickerSnapshot.textContent = status.last_snapshot_at
      ? `${formatClock(status.last_snapshot_at)} (${status.snapshot_file_count ?? 0} files)`
      : "Pending";
  }
  if (els.watchedScope) els.watchedScope.textContent = status.watched_path || "./sandbox";

  const level = String(status.risk_level || "Low");
  const isHigh = level === "High" || status.monitoring === "Detection in progress" || status.monitoring === "Contained";
  const isMedium = !isHigh && level === "Medium";

  if (els.tickerDot) {
    els.tickerDot.className = `live-dot ${isHigh ? "is-high" : status.watching ? "" : "is-offline"}`;
  }

  // Situation band classes
  if (els.situationBand) {
    els.situationBand.classList.remove("is-low", "is-medium", "is-high");
    els.situationBand.classList.add(isHigh ? "is-high" : isMedium ? "is-medium" : "is-low");
  }

  if (els.situationBadge) {
    els.situationBadge.textContent = `${level} · ${status.monitoring || "Monitoring"}`;
  }

  const det = status.latest_detection;
  const f = status.latest_features || {};
  const hp = status.honeypots || {};

  // Narrative headline
  let headline = `Watching ${status.protected_file_count ?? 0} files. Nothing unusual in the last 5 minutes.`;
  if (status.monitoring === "Restoring") {
    headline = "Restoring sandbox files from clean pre-attack snapshot.";
  } else if (status.monitoring === "Restored" && status.status_message) {
    headline = status.status_message;
  } else if (isHigh && det) {
    if (det.headline) {
      headline = det.headline;
    } else {
      const triggeredList = Array.isArray(hp?.triggered_files) ? hp.triggered_files : [];
      const decoyCount = triggeredList.length;
      const affected = Math.max(0, Number(status.affected_file_count ?? 0));
      const procLabel = det.process_name && det.process_name !== "unknown" ? det.process_name : "unknown";
      const procClause = det.pid ? `Process ${procLabel}, PID ${det.pid}.` : `Process ${procLabel}.`;
      if (decoyCount > 0 && affected > 0) {
        headline = `Mass encryption in progress. ${affected} files affected, ${decoyCount} of them decoys. ${procClause}`;
      } else if (decoyCount === 1) {
        headline = `Decoy file touched: ${triggeredList[0]}. ${procClause}`;
      } else if (decoyCount > 1) {
        headline = `Decoy files touched: ${triggeredList.join(", ")}. ${procClause}`;
      } else {
        const rawReason = Array.isArray(det.reasons) && det.reasons.length ? det.reasons[0] : "Mass encryption in progress";
        headline = `${rawReason.replace(/\.$/, "")}. ${affected} files affected. ${procClause}`;
      }
    }
  } else if (isMedium) {
    headline = `Elevated file churn detected. Risk score ${status.risk_score}. Inspect recent windows.`;
  }
  if (els.situationTitle) {
    els.situationTitle.textContent = headline;
  }

  if (els.situationTimer) {
    if (isHigh && det?.ts) {
      els.situationTimer.textContent = `Elapsed ${formatElapsedSince(det.ts)}`;
    } else {
      els.situationTimer.textContent = status.watching ? "Live watch active" : "Monitor paused";
    }
  }

  // 4-step containment checklist
  if (els.containmentSteps) {
    const stepSnapshot = (status.snapshot_file_count || 0) > 0;
    const actionLower = String(det?.action_taken || "").toLowerCase();
    const stepLocked = Boolean(det && (actionLower.includes("locked") || status.monitoring === "Contained"));
    const stepProcess = Boolean(det && det.process_name);
    const stepAlert = Boolean(det && det.ts);

    const steps = [
      { label: "Snapshot verified", done: stepSnapshot },
      { label: "Folder locked", done: stepLocked },
      { label: "Process attributed", done: stepProcess },
      { label: "Alert logged", done: stepAlert },
    ];
    els.containmentSteps.innerHTML = steps
      .map(
        (s) =>
          `<li class="step-chip ${s.done ? "is-done" : ""}"><span class="step-mark" aria-hidden="true">${
            s.done ? "✓" : " "
          }</span><span>${escapeHtml(s.label)}</span></li>`
      )
      .join("");
  }

  // Ledger numbers (clamped non-negative)
  animateNumber(els.numProtected, "protected", Math.max(0, Number(status.protected_file_count ?? 0)));
  animateNumber(els.numAffected, "affected", Math.max(0, Number(status.affected_file_count ?? 0)));
  animateNumber(els.numScore, "score", Math.max(0, Math.min(100, Number(status.risk_score ?? 0))));
  animateNumber(els.numToday, "today", Math.max(0, Number(status.detections_today ?? 0)));
  if (els.numRiskLabel) els.numRiskLabel.textContent = level;
  if (els.numAllTime) els.numAllTime.textContent = `${Math.max(0, Number(status.detections_total ?? 0))} total`;

  // Live feature strip
  if (els.featEvents) els.featEvents.textContent = `${Number(f.events_per_sec || 0).toFixed(1)}/s`;
  if (els.featRenames) els.featRenames.textContent = `${Number(f.renames_per_sec || 0).toFixed(1)}/s`;
  if (els.featEntropy) els.featEntropy.textContent = Number(f.avg_entropy || 0).toFixed(2);
  if (els.featExt) els.featExt.textContent = `${Number(f.extension_change_rate || 0).toFixed(1)}/s`;

  // Honeypots panel
  const triggered = Array.isArray(hp.triggered_files) ? hp.triggered_files : [];
  if (els.honeypotSummary) {
    els.honeypotSummary.textContent = triggered.length > 0 ? `${triggered.length} tripped` : `${hp.armed_count ?? 5} armed`;
  }
  if (els.honeypotLastTouched) {
    els.honeypotLastTouched.textContent = hp.last_touched_at
      ? `Last touched ${formatClock(hp.last_touched_at)}`
      : "Untouched";
  }
  if (els.honeypotList && Array.isArray(hp.files)) {
    const trigSet = new Set(triggered.map((x) => String(x).toLowerCase()));
    els.honeypotList.innerHTML = hp.files
      .map((filename) => {
        const fname = typeof filename === "string" ? filename : filename?.name || "";
        const isTripped = trigSet.has(fname.toLowerCase());
        return `
          <li class="honeypot-item ${isTripped ? "is-tripped" : ""}">
            <span class="honeypot-name" title=".vault/${escapeHtml(fname)}">${escapeHtml(fname)}</span>
            <span class="honeypot-state">${isTripped ? "Tripped" : "Armed"}</span>
          </li>
        `;
      })
      .join("");
  }

  // Containment & controls state
  if (els.containmentMeta) {
    els.containmentMeta.textContent = status.snapshot_file_count
      ? `Snapshot holds ${status.snapshot_file_count} verified files`
      : "No snapshot";
  }

  const activeIncidentId = status.current_incident_id || state.incidents[0]?.id || "";
  if (els.reportLatestBtn) {
    if (activeIncidentId) {
      els.reportLatestBtn.disabled = false;
      els.reportLatestBtn.dataset.incidentId = activeIncidentId;
    } else {
      els.reportLatestBtn.disabled = true;
      els.reportLatestBtn.dataset.incidentId = "";
    }
  }

  const canKill = Boolean(det && det.pid && (status.monitoring === "Contained" || status.monitoring === "Detection in progress" || status.simulator_running));
  if (els.btnKill) {
    els.btnKill.disabled = state.busyAction || !canKill;
    els.btnKill.textContent = det?.pid && canKill ? `Stop process (${det.pid})` : "Stop process";
  }
  if (els.btnSimulate) els.btnSimulate.disabled = state.busyAction || Boolean(status.simulator_running);
  if (els.btnNormal) els.btnNormal.disabled = state.busyAction;
  if (els.btnRestore) els.btnRestore.disabled = state.busyAction;
  if (els.btnReset) els.btnReset.disabled = state.busyAction;

  if (els.actionStatusNote) {
    els.actionStatusNote.textContent = state.lastActionNote || status.status_message || `${status.monitoring} active.`;
  }
}

function renderEventsTable() {
  if (!els.liveEventsBody) return;
  const q = state.searchQuery.trim().toLowerCase();
  const rows = state.events.filter((ev) => {
    if (!q) return true;
    const hay = [
      ev.ts,
      ev.risk_level,
      ev.layer,
      ev.process_name,
      ev.pid,
      ev.reasons,
      ev.action_taken,
      ev.is_honeypot ? "decoy honeypot" : "",
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });

  if (els.liveIncidentsCount) {
    els.liveIncidentsCount.textContent = `${rows.length} of ${state.events.length} events`;
  }

  if (rows.length === 0) {
    els.liveEventsBody.innerHTML = `<tr><td colspan="6" class="empty-line">${
      state.events.length === 0
        ? "No incidents yet. Run a drill to see one."
        : "No matching events for current filter."
    }</td></tr>`;
    return;
  }

  els.liveEventsBody.innerHTML = rows
    .map((ev) => {
      const level = String(ev.risk_level || "Low");
      const cls = level === "High" ? "is-high" : level === "Medium" ? "is-medium" : "is-low";
      const decoyBadge = ev.is_honeypot ? `<span class="decoy-tag">Decoy</span>` : "";
      const proc = ev.process_name ? `${ev.process_name}${ev.pid ? ` (${ev.pid})` : ""}` : "unattributed";
      return `
        <tr>
          <td class="mono">${escapeHtml(formatClock(ev.ts))}</td>
          <td><span class="risk-tag ${cls}">${escapeHtml(level)}</span>${decoyBadge}</td>
          <td class="num">${escapeHtml(String(ev.score ?? 0))}</td>
          <td class="mono">${escapeHtml(ev.layer || "-")}</td>
          <td class="mono">${escapeHtml(proc)}</td>
          <td>
            <div>${escapeHtml(ev.reasons || "-")}</div>
            <div class="stat-sub">${escapeHtml(ev.action_taken || "-")}</div>
          </td>
        </tr>
      `;
    })
    .join("");
}

function renderIncidentsTable() {
  const incidents = state.incidents || [];
  if (els.railIncidentCount) {
    els.railIncidentCount.textContent = String(incidents.length);
  }
  if (!els.incidentsBody) return;

  const q = state.searchQuery.trim().toLowerCase();
  const filtered = incidents.filter((inc) => {
    if (!q) return true;
    const hay = [
      inc.id,
      inc.risk_level,
      inc.process_name,
      inc.pid,
      (inc.reasons || []).join(" "),
      inc.honeypot_touched ? "honeypot decoy" : "",
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });

  if (els.incidentsCountMeta) {
    els.incidentsCountMeta.textContent = `${filtered.length} grouped incidents (60s window)`;
  }

  if (filtered.length === 0) {
    els.incidentsBody.innerHTML = `<tr><td colspan="7" class="empty-line">No incidents yet. Run a drill to see one.</td></tr>`;
    return;
  }

  const nextHtml = filtered
    .map((inc) => {
      const level = String(inc.risk_level || "Low");
      const cls = level === "High" ? "is-high" : level === "Medium" ? "is-medium" : "is-low";
      const decoy = inc.honeypot_touched ? `<span class="decoy-tag">Honeypot</span>` : "";
      const proc = inc.process_name ? `${inc.process_name}${inc.pid ? ` (${inc.pid})` : ""}` : "unattributed";
      const reasons = (inc.reasons || []).slice(0, 2).join("; ") || "-";
      const filesCount = (inc.affected_files || []).length;
      const lastAction = (inc.containment_actions || []).slice(-1)[0] || inc.status || "Logged";
      const pdfUrl = `/api/incidents/${encodeURIComponent(inc.id)}/report.pdf`;
      return `
        <tr>
          <td class="mono">${escapeHtml(inc.id)}</td>
          <td class="mono">${escapeHtml(formatClock(inc.detected_at))}</td>
          <td><span class="risk-tag ${cls}">${escapeHtml(level)}</span>${decoy}</td>
          <td class="num">${escapeHtml(String(inc.peak_score ?? 0))}</td>
          <td class="mono">${escapeHtml(proc)}</td>
          <td>
            <div>${escapeHtml(reasons)}</div>
            <div class="stat-sub">${filesCount} affected · ${escapeHtml(lastAction)}</div>
          </td>
          <td class="num">
            <a class="btn btn-secondary btn-sm" href="${pdfUrl}" download>Download incident report</a>
          </td>
        </tr>
      `;
    })
    .join("");

  if (els.incidentsBody.innerHTML !== nextHtml) {
    els.incidentsBody.innerHTML = nextHtml;
  }
}

function renderMetrics(m) {
  if (!m) return;
  state.metrics = m;
  const pct = (v) => `${(Number(v || 0) * 100).toFixed(1)}%`;
  const cv = m.cv_metrics || {};
  const cvText = (k) =>
    cv[k] ? `5-fold CV: ${pct(cv[k].mean)} +/- ${(Number(cv[k].std || 0) * 100).toFixed(1)}%` : "Holdout split";

  if (els.modelVersionMeta) {
    els.modelVersionMeta.textContent = `${m.version || "v1.0.0"} · ${m.algorithm || "RandomForestClassifier"}`;
  }
  if (els.metricAcc) els.metricAcc.textContent = pct(m.accuracy);
  if (els.metricAccCv) els.metricAccCv.textContent = cvText("accuracy");
  if (els.metricPrec) els.metricPrec.textContent = pct(m.precision);
  if (els.metricPrecCv) els.metricPrecCv.textContent = cvText("precision");
  if (els.metricRec) els.metricRec.textContent = pct(m.recall);
  if (els.metricRecCv) els.metricRecCv.textContent = cvText("recall");
  if (els.metricF1) els.metricF1.textContent = pct(m.f1);
  if (els.metricF1Cv) els.metricF1Cv.textContent = cvText("f1");

  if (els.modelDatasetMeta) {
    els.modelDatasetMeta.textContent = `Trained on ${m.train_samples || 0} samples · Tested on ${m.test_samples || 0} holdout samples`;
  }

  renderConfusionMatrix(els.confusionWrap, m.confusion_matrix);
  renderFeatureImportances(els.importanceWrap, m.feature_importances);
}

async function fetchJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok && !data.ok && !data.error && !data.message) {
    throw new Error(`HTTP ${res.status}`);
  }
  return { ok: res.ok, data };
}

function renderRecentActivity(items) {
  if (!els.recentActivityList) return;
  const rows = Array.isArray(items) ? items.slice(0, 8) : [];
  if (els.recentActivityMeta) {
    els.recentActivityMeta.textContent = rows.length
      ? `${rows.length} recent watcher event${rows.length === 1 ? "" : "s"}`
      : "Last 8 watcher events";
  }
  if (rows.length === 0) {
    const emptyHtml = `<li class="activity-empty">No file activity yet.</li>`;
    if (els.recentActivityList.innerHTML !== emptyHtml) {
      els.recentActivityList.innerHTML = emptyHtml;
    }
    return;
  }
  const html = rows
    .map((ev) => {
      const evType = String(ev.event_type || "modified").toLowerCase();
      const cls =
        evType === "deleted"
          ? "is-deleted"
          : evType === "moved"
          ? "is-moved"
          : evType === "created"
          ? "is-created"
          : "";
      const fileLabel = ev.file_name || "-";
      return `
        <li class="activity-row">
          <span class="activity-time">${escapeHtml(formatClock(ev.ts))}</span>
          <span class="activity-type ${cls}">${escapeHtml(evType)}</span>
          <span class="activity-file" title="${escapeHtml(fileLabel)}">${escapeHtml(fileLabel)}</span>
        </li>
      `;
    })
    .join("");
  if (els.recentActivityList.innerHTML !== html) {
    els.recentActivityList.innerHTML = html;
  }
}

async function pollLive() {
  try {
    const [sRes, tRes, aRes, eRes, iRes] = await Promise.all([
      fetchJson("/api/status"),
      fetchJson("/api/telemetry"),
      fetchJson("/api/activity?limit=8"),
      fetchJson("/api/events?limit=40"),
      fetchJson("/api/incidents?limit=50"),
    ]);
    renderStatus(sRes.data);
    state.telemetry = Array.isArray(tRes.data) ? tRes.data : [];
    renderRiskTimeline(els.timelineSvg, state.telemetry);
    if (els.timelineRangeMeta) {
      els.timelineRangeMeta.textContent = `${state.telemetry.length} windows · 1.5s cadence`;
    }
    state.activity = Array.isArray(aRes.data) ? aRes.data : aRes.data?.activity || [];
    renderRecentActivity(state.activity);
    state.events = Array.isArray(eRes.data) ? eRes.data : [];
    renderEventsTable();
    state.incidents = Array.isArray(iRes.data?.incidents) ? iRes.data.incidents : [];
    renderIncidentsTable();
  } catch (err) {
    if (els.actionStatusNote) {
      els.actionStatusNote.textContent = "Couldn't reach the monitor. It may still be starting.";
    }
    if (els.tickerDot) {
      els.tickerDot.className = "live-dot is-offline";
    }
  }
}

async function loadMetrics() {
  try {
    const { ok, data } = await fetchJson("/api/metrics");
    if (ok) renderMetrics(data);
  } catch {
    // Non-fatal on boot if training is still settling
  }
}

async function runAction(url, pendingText) {
  if (state.busyAction) return;
  state.busyAction = true;
  state.lastActionNote = pendingText;
  if (els.actionStatusNote) els.actionStatusNote.textContent = pendingText;

  try {
    const { data } = await fetchJson(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    state.lastActionNote = data.message || data.error || "Action completed.";
  } catch {
    state.lastActionNote = "Request failed. Verify Sentinel monitor is running.";
  } finally {
    state.busyAction = false;
    await pollLive();
  }
}

function appendMessage(role, text, sources = [], layer = "") {
  if (!els.drawerMessages) return null;
  const wrap = document.createElement("div");
  wrap.className = `msg ${role === "user" ? "is-user" : "is-assistant"}`;
  const meta = role === "user" ? "Analyst" : `Sentinel${layer ? ` · ${layer}` : ""}`;
  const srcHtml =
    sources && sources.length
      ? `<div class="msg-sources">Sources: ${sources.map((s) => escapeHtml(s)).join(", ")}</div>`
      : "";
  wrap.innerHTML = `
    <div class="msg-meta">${escapeHtml(meta)}</div>
    <div class="msg-body">${escapeHtml(text)}</div>
    ${srcHtml}
  `;
  els.drawerMessages.appendChild(wrap);
  els.drawerMessages.scrollTop = els.drawerMessages.scrollHeight;
  return wrap;
}

async function askAssistant(question) {
  const clean = String(question || "").trim();
  if (!clean) return;
  appendMessage("user", clean);
  if (els.drawerInput) els.drawerInput.value = "";

  const typingNode = appendMessage("assistant", "Reviewing telemetry and event records...");
  try {
    const { data } = await fetchJson("/api/assistant", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: clean }),
    });
    if (typingNode) typingNode.remove();
    appendMessage(
      "assistant",
      data.answer || data.error || "No telemetry available to answer that question.",
      data.sources || [],
      data.layer || "local"
    );
  } catch {
    if (typingNode) typingNode.remove();
    appendMessage("assistant", "Could not reach /api/assistant.", [], "error");
  }
}

function wireEvents() {
  els.railBtns.forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view || "live"));
  });

  if (els.themeToggle) {
    els.themeToggle.addEventListener("click", toggleTheme);
  }

  wireDialog(els.drawer, els.drawerClose);
  wireDialog(els.shortcutsModal, els.shortcutsClose);

  if (els.askBtn) {
    els.askBtn.addEventListener("click", () => {
      openDialog(els.drawer);
      els.drawerInput?.focus();
    });
  }

  if (els.shortcutsBtn) {
    els.shortcutsBtn.addEventListener("click", () => openDialog(els.shortcutsModal));
  }

  if (els.drawerForm) {
    els.drawerForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      askAssistant(els.drawerInput?.value || "");
    });
  }

  els.drawerChips.forEach((chip) => {
    chip.addEventListener("click", () => askAssistant(chip.dataset.question || chip.textContent));
  });

  if (els.btnSimulate) {
    els.btnSimulate.addEventListener("click", () =>
      runAction("/api/simulate", "Launching sandbox attack drill...")
    );
  }
  if (els.btnNormal) {
    els.btnNormal.addEventListener("click", () =>
      runAction("/api/normal", "Running benign office workload...")
    );
  }
  if (els.btnKill) {
    els.btnKill.addEventListener("click", () =>
      runAction("/api/kill", "Terminating attributed process...")
    );
  }
  if (els.btnRestore) {
    els.btnRestore.addEventListener("click", () =>
      runAction("/api/restore", "Restoring files from pre-attack snapshot...")
    );
  }
  if (els.btnReset) {
    els.btnReset.addEventListener("click", () =>
      runAction("/api/reset", "Resetting sandbox and re-arming honeypots...")
    );
  }

  if (els.reportLatestBtn) {
    els.reportLatestBtn.addEventListener("click", () => {
      const id = els.reportLatestBtn.dataset.incidentId;
      if (id) {
        window.location.href = `/api/incidents/${encodeURIComponent(id)}/report.pdf`;
      }
    });
  }

  const syncSearch = (val) => {
    state.searchQuery = val;
    if (els.searchInput && els.searchInput.value !== val) els.searchInput.value = val;
    if (els.incidentsSearchInput && els.incidentsSearchInput.value !== val) {
      els.incidentsSearchInput.value = val;
    }
    renderEventsTable();
    renderIncidentsTable();
  };

  els.searchInput?.addEventListener("input", (e) => syncSearch(e.target.value));
  els.incidentsSearchInput?.addEventListener("input", (e) => syncSearch(e.target.value));

  // Keyboard shortcuts: A ask, R restore, / search, ? help, T night shift
  document.addEventListener("keydown", (ev) => {
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    const editing = tag === "input" || tag === "textarea";
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;

    if (editing) {
      if (ev.key === "Escape") document.activeElement.blur();
      return;
    }

    if (ev.key === "a" || ev.key === "A") {
      ev.preventDefault();
      if (els.drawer?.open) closeDialog(els.drawer);
      else {
        openDialog(els.drawer);
        els.drawerInput?.focus();
      }
    } else if (ev.key === "r" || ev.key === "R") {
      ev.preventDefault();
      runAction("/api/restore", "Restoring files from pre-attack snapshot...");
    } else if (ev.key === "/") {
      ev.preventDefault();
      if (state.view === "incidents") els.incidentsSearchInput?.focus();
      else {
        setView("live");
        els.searchInput?.focus();
      }
    } else if (ev.key === "?") {
      ev.preventDefault();
      if (els.shortcutsModal?.open) closeDialog(els.shortcutsModal);
      else openDialog(els.shortcutsModal);
    } else if (ev.key === "t" || ev.key === "T") {
      ev.preventDefault();
      toggleTheme();
    }
  });
}

function init() {
  const saved = localStorage.getItem("sentinel-theme") || "light";
  applyTheme(saved);
  wireEvents();
  setView("live");
  pollLive();
  loadMetrics();
  setInterval(pollLive, 2000);
}

init();
