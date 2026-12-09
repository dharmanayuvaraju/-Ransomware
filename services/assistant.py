"""Two-layer 'Ask Sentinel' incident explainer (offline Layer 1 + optional LLM Layer 2)."""

from datetime import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib import error as urlerror
from urllib import request as urlrequest

from config import SentinelConfig


def _fmt_clock(iso: Optional[str]) -> str:
    if not iso:
        return "unknown time"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%H:%M:%S")
    except ValueError:
        return iso[:19]


def detect_intent(question: str) -> str:
    q = (question or "").strip().lower()
    if any(k in q for k in ("honeypot", "decoy", "canary", "vault", "trap")):
        return "honeypots"
    if any(k in q for k in ("safe to restore", "can i restore", "should i restore", "restore")):
        return "safe_to_restore"
    if any(k in q for k in ("containment", "lock", "backup", "backed up", "snapshot", "did sentinel do")):
        return "containment"
    if any(k in q for k in ("which file", "what file", "files were hit", "encrypted", "affected", "impact")):
        return "which_files"
    if any(k in q for k in ("why", "high", "score", "reason", "trigger", "entropy", "model")):
        return "why_high_risk"
    if any(k in q for k in ("process", "pid", "who", "program")):
        return "process"
    if any(k in q for k in ("next", "do now", "should i do", "recommend", "step")):
        return "next_steps"
    return "what_happened"


def _layer1_explain(
    question: str,
    status: Dict[str, Any],
    latest: Optional[Dict[str, Any]],
    events: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    honeypots: Dict[str, Any],
) -> Dict[str, Any]:
    """Deterministic grounded explainer citing real event/incident IDs only."""
    intent = detect_intent(question)
    active_inc = incidents[0] if incidents else None
    event_ids = [f"event #{e['id']}" for e in events[:4]]
    if active_inc:
        event_ids.insert(0, active_inc["id"])

    # Clean quiet state
    if not latest and not events and not active_inc:
        if intent == "honeypots":
            armed = honeypots.get("armed_count", 0)
            total = honeypots.get("total_count", 5)
            return {
                "answer": (
                    f"{armed} of {total} canary decoy files are armed inside .vault. "
                    "None have been touched since monitoring started."
                ),
                "intent": intent,
                "layer": "layer1",
                "sources": ["honeypot status"],
            }
        return {
            "answer": (
                f"Nothing suspicious has happened since monitoring started. "
                f"Sentinel is watching {status.get('protected_file_count', 0)} files "
                f"with risk score {status.get('risk_score', 0)}/100 ({status.get('risk_level', 'Low')})."
            ),
            "intent": "status_idle",
            "layer": "layer1",
            "sources": ["live monitor status"],
        }

    # Gather real facts safely from latest detection / incident
    ref = latest or {}
    inc_feats = (active_inc or {}).get("features") or ref.get("features") or {}
    proc_name = ref.get("process_name") or (active_inc or {}).get("process_name") or "an unidentified process"
    pid = ref.get("pid") or (active_inc or {}).get("pid")
    proc_desc = f"{proc_name} (PID {pid})" if pid else proc_name
    ts_clock = _fmt_clock(ref.get("ts") or (active_inc or {}).get("detected_at"))
    score = ref.get("risk_score", (active_inc or {}).get("peak_score", status.get("risk_score", 0)))
    level = ref.get("risk_level", (active_inc or {}).get("risk_level", status.get("risk_level", "Low")))
    reasons = ref.get("reasons") or (active_inc or {}).get("reasons") or []
    affected = ref.get("affected_files") or (active_inc or {}).get("affected_files") or []
    ra = ref.get("response_actions") or {}
    backed_up = ra.get("files_backed_up", (active_inc or {}).get("files_backed_up", 0))
    locked = ra.get("folder_locked", False) or ra.get("files_locked", 0) > 0
    sim_alive = bool(status.get("simulator_running"))

    if intent == "honeypots":
        touched_list = honeypots.get("triggered_files") or (active_inc or {}).get("honeypot_files") or []
        if touched_list:
            affected_now = int(status.get("affected_file_count", 0))
            if affected_now > 0:
                answer = (
                    f"Mass encryption in progress. {affected_now} files affected, "
                    f"{len(touched_list)} of them decoys ({', '.join(touched_list)}). "
                    f"Last decoy hit at {_fmt_clock(honeypots.get('last_touched_at'))}."
                )
            elif len(touched_list) == 1:
                answer = (
                    f"Decoy file touched: {touched_list[0]} at "
                    f"{_fmt_clock(honeypots.get('last_touched_at'))}. Process {proc_desc}."
                )
            else:
                answer = (
                    f"Decoy files touched: {', '.join(touched_list)} at "
                    f"{_fmt_clock(honeypots.get('last_touched_at'))}. Process {proc_desc}."
                )
        else:
            answer = (
                f"{honeypots.get('armed_count', 0)} of {honeypots.get('total_count', 5)} "
                f"honeypot files are armed in .vault; status is {honeypots.get('status', 'Armed')}."
            )
    elif intent == "why_high_risk":
        renames = float(inc_feats.get("renames_per_sec", 0))
        ent = float(inc_feats.get("avg_entropy", 0))
        notes = int(inc_feats.get("ransom_note_count", 0))
        reason_text = "; ".join(reasons) if reasons else "combined feature thresholds were exceeded"
        answer = (
            f"Risk reached {score}/100 ({level}) because {reason_text}. "
            f"The window measured {renames:.1f} renames/s, {ent:.2f} bits/byte average entropy, "
            f"and {notes} ransom note drop(s)."
        )
    elif intent == "which_files":
        affected_cnt = int(status.get("affected_file_count", 0))
        sample_names = [Path(p).name for p in affected[:6]]
        touched_decoys = honeypots.get("triggered_files") or (active_inc or {}).get("honeypot_files") or []
        decoy_suffix = (
            f" ({len(touched_decoys)} decoy file(s) in .vault were also touched)"
            if touched_decoys
            else ""
        )
        if sample_names and affected_cnt > 0:
            more = f" and {max(0, affected_cnt - 6)} more" if affected_cnt > 6 else ""
            answer = (
                f"{affected_cnt} original user file(s) affected by {proc_desc}, including "
                f"{', '.join(sample_names)}{more}{decoy_suffix}."
            )
        elif touched_decoys and affected_cnt == 0:
            answer = (
                f"0 original user files were encrypted; "
                f"{len(touched_decoys)} decoy file(s) touched ({', '.join(touched_decoys)})."
            )
        else:
            answer = f"{affected_cnt} original user file(s) affected by {proc_desc}{decoy_suffix}."
    elif intent == "containment":
        snap_count = status.get("snapshot_file_count", 0)
        verified_count = int(backed_up or snap_count or 0)
        lock_msg = "folder locked read-only" if locked else "read-only lock attempted"
        answer = (
            f"{verified_count} files verified in snapshot, {lock_msg}. "
            f"Active writer state: {proc_desc}."
        )
    elif intent == "safe_to_restore":
        if sim_alive:
            answer = (
                f"Hold on restoring: {proc_desc} is still running. "
                "Stop the process first, then click Restore files to recover from the clean snapshot."
            )
        elif status.get("affected_file_count", 0) == 0 and not latest:
            answer = "The sandbox is already clean and restored with matching checksums."
        else:
            answer = (
                f"Yes, it is safe to restore. No active attack process is running, "
                f"and {backed_up or status.get('snapshot_file_count', 0)} clean snapshot files are available to verify checksums."
            )
    elif intent == "process":
        state_note = "still active" if sim_alive else "no longer active"
        answer = (
            f"At {ts_clock}, Sentinel attributed file mutations to {proc_desc}. "
            f"That process is currently {state_note}."
        )
    elif intent == "next_steps":
        if sim_alive:
            answer = f"1. Click Stop process to terminate {proc_desc}. 2. Click Restore files to decode and verify checksums. 3. Download the PDF incident report."
        elif status.get("affected_file_count", 0) > 0:
            answer = "1. Click Restore files to unlock sandbox and recover all files byte-for-byte. 2. Download the PDF incident report for audit records."
        else:
            answer = "Sandbox is clean and armed. Download the PDF report for the latest incident or monitor telemetry."
    else:  # what_happened
        if active_inc and active_inc.get("status") == "restored" and not latest:
            answer = (
                f"Last incident ({active_inc['id']}) started at {_fmt_clock(active_inc.get('detected_at'))} "
                f"from {proc_name} (peak {score}/100 {level}). It has since been restored cleanly "
                f"({active_inc.get('files_restored', 0)} files recovered)."
            )
        else:
            summary_line = ref.get("headline") or (active_inc or {}).get("title")
            snap_count = int(backed_up or status.get("snapshot_file_count", 0) or 0)
            lock_phrase = (
                f"{snap_count} files verified in snapshot, folder locked read-only."
                if locked
                else f"{snap_count} files verified in snapshot."
            )
            if summary_line:
                answer = f"{summary_line} Score {score}/100 ({level}). {lock_phrase}"
            else:
                note_cnt = int(inc_feats.get("ransom_note_count", 0))
                ev_total = int(inc_feats.get("total_events", len(affected)))
                answer = (
                    f"At {ts_clock} a process called {proc_desc} modified {ev_total} items "
                    f"and left {note_cnt} ransom note(s) (score {score}/100, {level}). {lock_phrase}"
                )

    return {
        "answer": answer,
        "intent": intent,
        "layer": "layer1",
        "sources": event_ids or ["live monitor status"],
    }


def ask_sentinel(
    question: str,
    *,
    config: SentinelConfig,
    status: Dict[str, Any],
    latest_detection: Optional[Dict[str, Any]],
    events: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    honeypots: Dict[str, Any],
) -> Dict[str, Any]:
    """Explain incident telemetry via Layer 1 deterministic rules or optional Layer 2 LLM."""
    base = _layer1_explain(question, status, latest_detection, events, incidents, honeypots)

    if not config.llm_api_key:
        return base

    # Layer 2 optional LLM enhancement: strictly metadata only, never file contents
    context_payload = {
        "monitoring_state": status.get("monitoring"),
        "risk_score": status.get("risk_score"),
        "risk_level": status.get("risk_level"),
        "protected_file_count": status.get("protected_file_count"),
        "affected_file_count": status.get("affected_file_count"),
        "honeypots": {
            "armed_count": honeypots.get("armed_count"),
            "status": honeypots.get("status"),
            "last_touched_file": honeypots.get("last_touched_file"),
        },
        "latest_detection": {
            "ts": (latest_detection or {}).get("ts"),
            "risk_score": (latest_detection or {}).get("risk_score"),
            "risk_level": (latest_detection or {}).get("risk_level"),
            "layer": (latest_detection or {}).get("layer"),
            "process_name": (latest_detection or {}).get("process_name"),
            "pid": (latest_detection or {}).get("pid"),
            "reasons": (latest_detection or {}).get("reasons"),
            "features": (latest_detection or {}).get("features"),
            "affected_files": [Path(p).name for p in ((latest_detection or {}).get("affected_files") or [])[:15]],
            "response_actions": (latest_detection or {}).get("response_actions"),
        }
        if latest_detection
        else None,
        "recent_events": [
            {
                "id": e.get("id"),
                "ts": e.get("ts"),
                "risk_level": e.get("risk_level"),
                "score": e.get("score"),
                "layer": e.get("layer"),
                "process_name": e.get("process_name"),
                "pid": e.get("pid"),
                "action_taken": e.get("action_taken"),
            }
            for e in events[:5]
        ],
    }

    req_body = {
        "model": config.llm_model,
        "temperature": 0.2,
        "max_tokens": 220,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are Sentinel's incident-response analyst. Answer concisely in 2-4 plain sentences "
                    "using ONLY the provided JSON metadata. Do not invent numbers or file names. "
                    "Calm, direct tone; no pleasantries."
                ),
            },
            {
                "role": "user",
                "content": f"Metadata:\n{json.dumps(context_payload)}\n\nQuestion: {question}",
            },
        ],
    }

    try:
        req = urlrequest.Request(
            f"{config.llm_base_url}/chat/completions",
            data=json.dumps(req_body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {config.llm_api_key}",
            },
            method="POST",
        )
        with urlrequest.urlopen(req, timeout=8.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        text = body["choices"][0]["message"]["content"].strip()
        if text:
            return {
                "answer": text,
                "intent": base["intent"],
                "layer": "layer2",
                "sources": base["sources"],
            }
    except (urlerror.URLError, urlerror.HTTPError, KeyError, IndexError, TimeoutError, OSError, ValueError):
        pass

    return base
