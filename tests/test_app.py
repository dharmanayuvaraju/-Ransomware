"""Flask API, snapshot/restore integrity, honeypot, incident report PDF, and assistant tests."""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import shutil
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "agent") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "agent"))

from app import create_app
from config import SentinelConfig, score_to_risk_level
from sentinel_agent.simulator import run_attack_simulation


def _make_test_config(tmp_path: Path, copy_models: bool = True) -> SentinelConfig:
    models_dir = tmp_path / "models"
    if copy_models and (REPO_ROOT / "models" / "model.pkl").is_file():
        shutil.copytree(REPO_ROOT / "models", models_dir)
    else:
        models_dir.mkdir(parents=True, exist_ok=True)

    sandbox_dir = tmp_path / "sandbox"
    backup_dir = tmp_path / ".sentinel_backup"
    events_db = tmp_path / ".sentinel" / "events.db"

    return SentinelConfig(
        repo_root=REPO_ROOT,
        agent_dir=REPO_ROOT / "agent",
        models_dir=models_dir,
        sandbox_dir=sandbox_dir,
        backup_dir=backup_dir,
        snapshot_dir=backup_dir / "snapshot",
        events_db_path=events_db,
        host="127.0.0.1",
        port=5055,
    )


def _hash_protected_files(sandbox_dir: Path) -> dict[str, str]:
    hashes = {}
    for p in sorted(sandbox_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(sandbox_dir)
        if p.name == ".sentinel_sandbox" or (len(rel.parts) > 0 and rel.parts[0] == ".vault"):
            continue
        hashes[str(rel)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def test_severity_three_tier_boundaries():
    assert score_to_risk_level(0) == "Low"
    assert score_to_risk_level(34) == "Low"
    assert score_to_risk_level(35) == "Medium"
    assert score_to_risk_level(69) == "Medium"
    assert score_to_risk_level(70) == "High"
    assert score_to_risk_level(100) == "High"


def test_api_routes_shapes_and_metrics(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    client = app.test_client()

    health = client.get("/api/health")
    assert health.status_code == 200
    hdata = health.get_json()
    assert hdata["status"] == "ok"
    assert hdata["sandbox_ready"] is True

    status = client.get("/api/status")
    assert status.status_code == 200
    sdata = status.get_json()
    for key in (
        "monitoring",
        "protected_file_count",
        "affected_file_count",
        "snapshot_file_count",
        "risk_score",
        "risk_level",
        "latest_features",
        "detections_today",
        "detections_total",
        "honeypots",
    ):
        assert key in sdata
    assert sdata["protected_file_count"] == 24
    assert sdata["affected_file_count"] == 0
    assert sdata["snapshot_file_count"] == 24
    assert sdata["honeypots"]["armed_count"] == 5

    telem = client.get("/api/telemetry")
    assert telem.status_code == 200
    assert isinstance(telem.get_json(), list)

    events = client.get("/api/events")
    assert events.status_code == 200
    assert isinstance(events.get_json(), list)

    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    mdata = metrics.get_json()
    assert "accuracy" in mdata
    assert "confusion_matrix" in mdata
    assert "feature_importances" in mdata

    incidents = client.get("/api/incidents")
    assert incidents.status_code == 200
    assert incidents.get_json()["incidents"] == []


def test_snapshot_restore_byte_for_byte_after_attack(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]
    client = app.test_client()

    before_hashes = _hash_protected_files(cfg.sandbox_dir)
    assert len(before_hashes) == 24

    summary = run_attack_simulation(cfg.sandbox_dir, cfg.sandbox_dir, delay_ms=0, extension_mode="mixed")
    assert summary.files_processed >= 24

    counts_during = service.get_sandbox_counts()
    assert counts_during["affected_file_count"] == 24
    # Protected count excludes ransom notes & honeypots so it stays fixed at 24
    assert counts_during["protected_file_count"] == 24
    assert counts_during["clean_file_count"] == 0

    res = client.post("/api/restore", json={})
    assert res.status_code == 200
    rdata = res.get_json()
    assert rdata["ok"] is True
    assert rdata["checksums_matched"] == rdata["checksums_total"]
    assert rdata["checksums_matched"] == 24

    after_hashes = _hash_protected_files(cfg.sandbox_dir)
    assert after_hashes == before_hashes

    status = client.get("/api/status").get_json()
    assert status["monitoring"] == "Restored"
    assert status["affected_file_count"] == 0
    assert status["protected_file_count"] == 24
    assert status["honeypots"]["armed_count"] == 5


def test_honeypot_detection_incident_grouping_pdf_and_assistant(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]
    client = app.test_client()

    # Empty assistant question returns 400
    assert client.post("/api/assistant", json={"question": ""}).status_code == 400

    # Idle assistant never invents detections
    idle_ans = client.post("/api/assistant", json={"question": "What happened?"}).get_json()
    assert idle_ans["intent"] == "status_idle"
    assert "Nothing suspicious" in idle_ans["answer"]

    # Touch a decoy file -> triggers immediate High detection
    decoy_path = service.honeypots.vault_dir / "passwords_backup.xlsx"
    decoy_path.write_bytes(b"corrupted-by-test")
    tampered = service.honeypots.scan_for_tampering()
    assert "passwords_backup.xlsx" in tampered

    ev1 = service.trigger_honeypot_alert(tampered, process_name="sim_test.exe", pid=44444)
    assert ev1["risk_level"] == "High"
    assert ev1["risk_score"] >= 90
    assert "Decoy file touched" in ev1["reasons"][0]

    # Trigger second detection within 60s -> grouped into the same incident
    ev2 = service.trigger_honeypot_alert(["wallet_recovery_seed.txt"], process_name="sim_test.exe", pid=44444)
    assert ev1["incident_id"] == ev2["incident_id"]

    # Telemetry & latest_features reflect real numbers
    status = client.get("/api/status").get_json()
    assert status["risk_level"] == "High"
    assert status["detections_today"] == 2
    assert status["detections_total"] == 2
    assert status["honeypots"]["status"] == "Triggered"

    # Event log carries is_honeypot flag
    events = client.get("/api/events").get_json()
    assert len(events) == 2
    assert all(e["is_honeypot"] is True for e in events)

    # PDF report generates valid %PDF document
    inc_id = ev1["incident_id"]
    pdf_res = client.get(f"/api/incidents/{inc_id}/report.pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.mimetype == "application/pdf"
    assert pdf_res.data.startswith(b"%PDF-")
    assert len(pdf_res.data) > 2000

    # Assistant answers all core analyst intents cleanly using real data
    for question, expected_intent in [
        ("What happened?", "what_happened"),
        ("Why is the risk high?", "why_high_risk"),
        ("Which files were hit?", "which_files"),
        ("What did containment do?", "containment"),
        ("Is it safe to restore?", "safe_to_restore"),
        ("What should I do next?", "next_steps"),
    ]:
        ans = client.post("/api/assistant", json={"question": question}).get_json()
        assert ans["intent"] == expected_intent
        assert ans["layer"] == "layer1"
        assert len(ans["sources"]) >= 1
        assert "!" not in ans["answer"]

    # Clean up read-only folder lock before tmp_path teardown
    client.post("/api/restore", json={})


def test_kill_refuses_unattributed_pid(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    client = app.test_client()

    # Refuses PID 1 / non-attributed PID
    res = client.post("/api/kill", json={"pid": 1})
    assert res.status_code == 403
    assert res.get_json()["ok"] is False

    # Rejects non-integer PID cleanly
    bad = client.post("/api/kill", json={"pid": "not-a-pid"})
    assert bad.status_code == 400


def test_detections_today_vs_all_time(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]

    yesterday_iso = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    service.event_store.log_event(
        ts=yesterday_iso,
        risk_level="High",
        score=88,
        layer="ml",
        process_name="old_proc",
        pid=999,
        reasons=["Historical detection"],
        features={},
        action_taken="Logged",
    )
    service.trigger_honeypot_alert(["passwords_backup.xlsx"], process_name="today_proc", pid=888)

    status = app.test_client().get("/api/status").get_json()
    assert status["detections_total"] == 2
    assert status["detections_today"] == 1
    app.test_client().post("/api/restore", json={})


def test_status_never_returns_negative_counts(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]
    client = app.test_client()

    with service._lock:
        service._state["current_score"] = -42
    service.started_at = service.started_at + 5000.0  # force monotonic delta < 0

    status = client.get("/api/status").get_json()
    for field in (
        "protected_file_count",
        "affected_file_count",
        "sandbox_file_count",
        "snapshot_file_count",
        "risk_score",
        "detections_today",
        "detections_total",
        "uptime_seconds",
    ):
        assert status[field] >= 0
    assert status["honeypots"]["armed_count"] >= 0


def test_containment_snapshot_count_nonzero_and_attack_vs_decoy_headlines(tmp_path):
    from sentinel_agent.detector import DetectionResult
    from sentinel_agent.features import WindowFeatures

    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]
    client = app.test_client()

    # Case 1: Decoy-only touch -> headline leads with decoy file
    decoy_ev = service.trigger_honeypot_alert(
        ["passwords_backup.xlsx"],
        process_name="python",
        pid=1949,
    )
    assert decoy_ev["headline"] == "Decoy file touched: passwords_backup.xlsx. Process python, PID 1949."
    events_decoy = client.get("/api/events").get_json()
    assert events_decoy[0]["reasons"][0] == decoy_ev["headline"]
    assert "Backed up 0" not in events_decoy[0]["action_taken"]
    assert "24 files verified in snapshot" in events_decoy[0]["action_taken"]

    ans_decoy = client.post("/api/assistant", json={"question": "What happened?"}).get_json()
    assert "Decoy file touched: passwords_backup.xlsx" in ans_decoy["answer"]
    ans_cont = client.post("/api/assistant", json={"question": "What did containment do?"}).get_json()
    assert "24 files verified in snapshot" in ans_cont["answer"]

    client.post("/api/restore", json={})

    # Case 2: Mass encryption together with decoys -> headline leads with mass encryption
    run_attack_simulation(cfg.sandbox_dir, cfg.sandbox_dir, delay_ms=0, extension_mode="mixed")
    report = service.monitor.responder.respond(cfg.sandbox_dir, cfg.backup_dir, [])
    assert report.files_backed_up == 24
    assert "Backed up 0" not in " ".join(report.actions_taken)
    assert "24 files verified in snapshot" in " ".join(report.actions_taken)

    feats = WindowFeatures(
        events_per_sec=14.0,
        renames_per_sec=6.0,
        avg_entropy=7.4,
        new_file_rate=1.0,
        extension_change_rate=6.0,
        ransom_note_count=2,
        total_events=30,
        window_seconds=5.0,
        process_name="python",
        process_pid=1949,
        affected_files=[str(cfg.sandbox_dir / "HOW_TO_DECRYPT.txt")],
    )
    res = DetectionResult(
        is_ransomware=True,
        severity="high",
        risk_level="High",
        detection_layer="both",
        rule_triggered=True,
        ml_triggered=True,
        rule_reasons=["Rapid renames + high entropy"],
        ml_probability=0.98,
        risk_score=96,
        model_version=service.detector.model_version,
        features=feats,
    )
    service._on_detection(res, report)

    status = client.get("/api/status").get_json()
    headline = status["latest_detection"]["headline"]
    assert status["affected_file_count"] == 24
    assert "24 files affected" in headline
    assert headline.startswith("Mass encryption in progress.")
    assert "of them decoys" in headline
    assert "Process python, PID 1949." in headline

    events_attack = client.get("/api/events").get_json()
    assert "24 files affected" in events_attack[0]["reasons"][0]
    assert "24 files verified in snapshot" in events_attack[0]["action_taken"]

    incidents = client.get("/api/incidents").get_json()["incidents"]
    assert incidents[0]["files_backed_up"] == 24
    assert len(incidents[0]["affected_files"]) == 24

    ans_attack = client.post("/api/assistant", json={"question": "What happened?"}).get_json()
    assert "24 files affected" in ans_attack["answer"]
    ans_files = client.post("/api/assistant", json={"question": "Which files were hit?"}).get_json()
    assert "24 original user file(s) affected" in ans_files["answer"]

    pdf_res = client.get(f"/api/incidents/{incidents[0]['id']}/report.pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.data.startswith(b"%PDF-")

    client.post("/api/restore", json={})


def test_recent_activity_endpoint_returns_latest_8_events(tmp_path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg, start_monitor=False)
    service = app.extensions["sentinel_service"]
    client = app.test_client()

    empty_res = client.get("/api/activity")
    assert empty_res.status_code == 200
    assert empty_res.get_json() == []

    for idx in range(10):
        service.monitor.extractor.add_event(
            "modified" if idx % 2 == 0 else "moved",
            str(cfg.sandbox_dir / f"doc_{idx}.txt"),
        )

    act_res = client.get("/api/activity?limit=8")
    assert act_res.status_code == 200
    rows = act_res.get_json()
    assert len(rows) == 8
    # Newest first: doc_9.txt .. doc_2.txt
    assert rows[0]["file_name"] == "doc_9.txt"
    assert rows[0]["event_type"] == "moved"
    assert rows[7]["file_name"] == "doc_2.txt"
    assert "ts" in rows[0]


def test_clean_clone_first_start_trains_model_and_builds_sandbox(tmp_path):
    cfg = _make_test_config(tmp_path, copy_models=False)
    assert not (cfg.models_dir / "model.pkl").exists()

    app = create_app(cfg, start_monitor=False)
    assert (cfg.models_dir / "model.pkl").is_file()
    assert (cfg.models_dir / "metrics.json").is_file()
    assert (cfg.sandbox_dir / ".sentinel_sandbox").is_file()
    assert (cfg.snapshot_dir / "manifest.json").is_file()

    res = app.test_client().get("/")
    assert res.status_code == 200
    assert b"sentinel" in res.data
