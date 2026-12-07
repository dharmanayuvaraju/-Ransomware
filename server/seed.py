"""Idempotent database seed script for instant product exploration after launch."""

from datetime import datetime, timedelta, timezone
import json
import logging
import os
import random
import secrets

from sentinel_server.config import get_settings
from sentinel_server.database import SessionLocal, init_db
from sentinel_server.models import (
    Agent,
    AlertDeliveryLog,
    EnrollmentKey,
    Incident,
    NotificationSetting,
    Organization,
    OrganizationMembership,
    TelemetrySample,
    User,
)
from sentinel_server.security import hash_password, hash_secret_token

logger = logging.getLogger("sentinel.seed")
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(message)s")


def seed_demo_data() -> None:
    """Create demo orgs, users (owner/admin/analyst), enrollment key, machine, and sample incidents."""
    settings = get_settings()
    if not settings.seed_demo:
        logger.info("SENTINEL_SEED_DEMO is false; skipping seed.")
        return

    init_db()
    db = SessionLocal()
    try:
        existing_org = db.query(Organization).filter(Organization.slug == "acme-security-corp").first()
        if existing_org:
            logger.info("Demo organization already seeded; skipping.")
            return

        owner_pw = settings.demo_owner_password or os.getenv("SENTINEL_DEMO_OWNER_PASSWORD") or "SentinelDemo!2026"
        admin_pw = settings.demo_admin_password or os.getenv("SENTINEL_DEMO_ADMIN_PASSWORD") or "SentinelDemo!2026"
        analyst_pw = settings.demo_analyst_password or os.getenv("SENTINEL_DEMO_ANALYST_PASSWORD") or "SentinelDemo!2026"
        enroll_raw = settings.demo_enrollment_key or f"snl_enroll_{secrets.token_hex(12)}"
        agent_raw = settings.demo_agent_api_key or f"snl_agent_{secrets.token_hex(16)}"

        org_primary = Organization(name=settings.demo_org_name, slug="acme-security-corp")
        org_secondary = Organization(name="Northstar Health Systems", slug="northstar-health")
        db.add_all([org_primary, org_secondary])
        db.flush()

        owner = User(
            email=settings.demo_owner_email.lower(),
            full_name="Elena Vance (CISO)",
            password_hash=hash_password(owner_pw),
        )
        admin = User(
            email=settings.demo_admin_email.lower(),
            full_name="Marcus Chen (SecOps Admin)",
            password_hash=hash_password(admin_pw),
        )
        analyst = User(
            email=settings.demo_analyst_email.lower(),
            full_name="Priya Nair (SOC Analyst)",
            password_hash=hash_password(analyst_pw),
        )
        db.add_all([owner, admin, analyst])
        db.flush()

        db.add_all(
            [
                OrganizationMembership(organization_id=org_primary.id, user_id=owner.id, role="owner"),
                OrganizationMembership(organization_id=org_primary.id, user_id=admin.id, role="admin"),
                OrganizationMembership(organization_id=org_primary.id, user_id=analyst.id, role="analyst"),
                # Owner also administers a second tenant so org-switching works out of the box
                OrganizationMembership(organization_id=org_secondary.id, user_id=owner.id, role="admin"),
            ]
        )

        db.add_all(
            [
                NotificationSetting(
                    organization_id=org_primary.id,
                    email_enabled=True,
                    email_recipients_json=json.dumps([settings.demo_owner_email, settings.demo_admin_email]),
                    telegram_enabled=bool(settings.telegram_enabled),
                    telegram_chat_id="",
                    min_severity="medium",
                ),
                NotificationSetting(
                    organization_id=org_secondary.id,
                    email_enabled=True,
                    email_recipients_json=json.dumps([settings.demo_owner_email]),
                    telegram_enabled=False,
                    telegram_chat_id="",
                    min_severity="high",
                ),
            ]
        )

        db.add(
            EnrollmentKey(
                organization_id=org_primary.id,
                label="Demo Fleet Enrollment Key",
                key_prefix=enroll_raw[:16],
                key_hash=hash_secret_token(enroll_raw),
                created_by_user_id=owner.id,
                used_count=1,
            )
        )

        now = datetime.now(timezone.utc)
        rng = random.Random(42)

        agent_specs = [
            {
                "hostname": "demo-workstation-01",
                "os": "Linux 6.6 (Container)",
                "watched_path": "/sandbox",
                "api_key_prefix": agent_raw[:16],
                "api_key_hash": hash_secret_token(agent_raw),
                "status": "online",
                "hb_offset_sec": 4,
            },
            {
                "hostname": "fin-erp-srv-02",
                "os": "Windows Server 2022",
                "watched_path": "C:\\Shares\\Finance\\Ledgers\\Quarterly",
                "api_key_prefix": "snl_agent_fincorp",
                "api_key_hash": hash_secret_token("snl_seed_fin_erp_srv_02"),
                "status": "alert",
                "hb_offset_sec": 9,
            },
            {
                "hostname": "eng-build-mac-04",
                "os": "macOS 15.2 Sequoia",
                "watched_path": "/Users/build/workspace/artifacts",
                "api_key_prefix": "snl_agent_engmac4",
                "api_key_hash": hash_secret_token("snl_seed_eng_build_mac_04"),
                "status": "online",
                "hb_offset_sec": 14,
            },
            {
                "hostname": "hr-payroll-win-07",
                "os": "Windows 11 Pro 24H2",
                "watched_path": "C:\\Users\\HRAdmin\\Documents\\Payroll2026",
                "api_key_prefix": "snl_agent_hrwin07",
                "api_key_hash": hash_secret_token("snl_seed_hr_payroll_win_07"),
                "status": "online",
                "hb_offset_sec": 22,
            },
            {
                "hostname": "db-replica-eu-03",
                "os": "Ubuntu 24.04 LTS",
                "watched_path": "/var/lib/postgresql/snapshots",
                "api_key_prefix": "snl_agent_dbeu03",
                "api_key_hash": hash_secret_token("snl_seed_db_replica_eu_03"),
                "status": "online",
                "hb_offset_sec": 85,  # stale > 60s (amber)
            },
            {
                "hostname": "exec-laptop-09",
                "os": "Windows 11 Pro 24H2",
                "watched_path": "C:\\Users\\evance\\OneDrive\\ExecutiveBriefs",
                "api_key_prefix": "snl_agent_exec09",
                "api_key_hash": hash_secret_token("snl_seed_exec_laptop_09"),
                "status": "offline",
                "hb_offset_sec": 420,
            },
            {
                "hostname": "backup-vault-01",
                "os": "Debian 12 Bookworm",
                "watched_path": "/mnt/immutable_vault/daily",
                "api_key_prefix": "snl_agent_bkvlt1",
                "api_key_hash": hash_secret_token("snl_seed_backup_vault_01"),
                "status": "online",
                "hb_offset_sec": 18,
            },
        ]

        agents = []
        for spec in agent_specs:
            ag = Agent(
                organization_id=org_primary.id,
                hostname=spec["hostname"],
                os=spec["os"],
                agent_version="1.0.0",
                model_version="v1.0.0",
                watched_path=spec["watched_path"],
                api_key_prefix=spec["api_key_prefix"],
                api_key_hash=spec["api_key_hash"],
                status=spec["status"],
                last_heartbeat_at=now - timedelta(seconds=spec["hb_offset_sec"]),
            )
            agents.append(ag)
        db.add_all(agents)
        db.flush()

        # Update enrollment used_count to match seeded fleet size
        enroll_rec = db.query(EnrollmentKey).filter(EnrollmentKey.organization_id == org_primary.id).first()
        if enroll_rec:
            enroll_rec.used_count = len(agents)

        process_pool = [
            ("python sentinel.py simulate", 48210),
            ("cryptolock_sim.exe", 19384),
            ("powershell.exe (attributed: parent shell)", 8412),
            ("archive_sync.py", 31204),
            ("backup_worker", 27911),
            ("python3", 12405),
        ]
        sample_files = [
            "Q1_general_ledger_2026.xlsx.locked",
            "payroll_employees_global_final.csv.locked",
            "board_strategy_presentation_v4.pptx.encrypted",
            "customer_contracts_emea_signed.pdf.locked",
            "postgres_base_backup_2026_12.tar.zst.locked",
            "treasury_wire_instructions.docx.locked",
            "research_dataset_normalized.parquet.encrypted",
        ]

        def _score_to_sev_and_risk(score: int):
            if score >= 90:
                return "critical", "High"
            if score >= 70:
                return "high", "High"
            if score >= 40:
                return "medium", "Medium"
            return "low", "Low"

        incidents = []
        # Deterministic 30 varied incidents spanning 14 days
        # Include open critical + open high + acknowledged medium + resolved historical items
        preset_profiles = [
            # (agent_idx, hours_ago, score, layer, status, note_count, proc_idx)
            (1, 0.35, 96, "both", "open", 2, 1),
            (3, 1.8, 84, "both", "open", 1, 2),
            (4, 3.2, 62, "rule", "acknowledged", 1, 3),
            (0, 6.5, 92, "both", "resolved", 1, 0),
            (2, 9.0, 34, "ml", "resolved", 0, 4),
        ]

        all_profiles = list(preset_profiles)
        score_bands = [94, 91, 86, 79, 74, 65, 54, 46, 36, 28]
        layers = ["both", "both", "rule", "ml"]
        for i in range(25):
            days_back = rng.uniform(0.6, 13.8)
            ag_idx = rng.choices([0, 1, 2, 3, 4, 5, 6], weights=[3, 5, 2, 4, 3, 1, 2])[0]
            score = max(22, min(99, rng.choice(score_bands) + rng.randint(-3, 3)))
            layer = rng.choice(layers)
            # Older incidents mostly resolved
            status = "resolved" if days_back > 1.2 else rng.choice(["open", "acknowledged", "resolved"])
            note_count = 2 if score >= 90 else (1 if score >= 65 and rng.random() > 0.3 else 0)
            proc_idx = rng.randrange(len(process_pool))
            all_profiles.append((ag_idx, days_back * 24.0, score, layer, status, note_count, proc_idx))

        for idx, (ag_idx, hours_ago, score, layer, status_val, note_count, proc_idx) in enumerate(all_profiles):
            ag = agents[ag_idx]
            det_time = now - timedelta(hours=hours_ago)
            mtta = round(rng.uniform(1.1, 3.8), 2)
            sev, rlevel = _score_to_sev_and_risk(score)
            proc_name, proc_pid = process_pool[proc_idx]
            proc_pid = proc_pid + idx

            renames = round(rng.uniform(3.2, 6.4), 2) if score >= 70 else round(rng.uniform(0.4, 2.2), 2)
            events_s = round(renames * rng.uniform(1.8, 2.6), 2)
            entropy = round(rng.uniform(7.55, 7.95), 2) if score >= 70 else round(rng.uniform(5.2, 6.9), 2)
            ext_rate = round(renames * 0.9, 2)
            ml_prob = round(min(0.99, max(0.21, score / 100.0 + rng.uniform(-0.05, 0.04))), 2)

            reasons = []
            if layer in ("rule", "both"):
                if note_count > 0:
                    reasons.append(f"Ransom note drop detected (HOW_TO_DECRYPT.txt) across {note_count} folder(s)")
                if renames >= 2.0 and entropy >= 7.2:
                    reasons.append(f"Rapid renames ({renames:.2f}/s) combined with high Shannon entropy ({entropy:.2f} bits/byte)")
                elif events_s >= 4.0:
                    reasons.append(f"Elevated file modification burst ({events_s:.1f} events/s)")

            prefix = ag.watched_path.rstrip("/\\")
            sep = "\\" if "\\" in ag.watched_path else "/"
            affected = [f"{prefix}{sep}{rng.choice(sample_files)}" for _ in range(rng.randint(2, 5))]
            note_files = [f"{prefix}{sep}HOW_TO_DECRYPT.txt"] if note_count >= 1 else []
            note_folders = [prefix] if note_count >= 1 else []

            inc = Incident(
                organization_id=org_primary.id,
                agent_id=ag.id,
                title=f"Ransomware behaviour on {ag.hostname} ({renames:.1f} renames/s, entropy {entropy:.2f})",
                severity=sev,
                risk_level=rlevel,
                status=status_val,
                detection_layer=layer,
                rule_reasons_json=json.dumps(reasons),
                ml_probability=ml_prob,
                risk_score=score,
                model_version="v1.0.0",
                process_name=proc_name,
                process_pid=proc_pid,
                detected_processes_json=json.dumps([
                    {"name": proc_name, "pid": proc_pid, "event_count": max(6, int(events_s * 5))}
                ]),
                features_json=json.dumps(
                    {
                        "events_per_sec": events_s,
                        "renames_per_sec": renames,
                        "avg_entropy": entropy,
                        "new_file_rate": round(rng.uniform(0.1, 0.8), 2),
                        "extension_change_rate": ext_rate,
                        "ransom_note_count": note_count,
                        "ransom_note_files": note_files,
                        "ransom_note_folders": note_folders,
                        "total_events": max(8, int(events_s * 5)),
                    }
                ),
                affected_files_json=json.dumps(affected),
                response_actions_json=json.dumps(
                    {
                        "folder_locked": score >= 70,
                        "backup_created": score >= 70,
                        "files_backed_up": rng.randint(14, 32) if score >= 70 else 0,
                        "files_locked": len(affected) if score >= 70 else 0,
                        "process_stopped": status_val == "resolved" and score >= 70,
                        "actions_taken": (
                            ["Backed up untouched files", "Locked protected directory read-only"]
                            if score >= 70
                            else ["Logged anomalous activity window"]
                        ),
                    }
                ),
                attack_started_at=det_time - timedelta(seconds=mtta),
                detected_at=det_time,
                mtta_seconds=mtta,
                resolved_at=(det_time + timedelta(minutes=rng.randint(4, 35))) if status_val == "resolved" else None,
            )
            incidents.append(inc)
        db.add_all(incidents)
        db.flush()

        # Seed recent telemetry history spanning last 55m so 15m/1h views populate immediately
        samples = []
        for step in range(42, 0, -1):
            t = now - timedelta(seconds=step * 75)
            ag = agents[step % 4]
            burst = step in (3, 14, 29)
            events_s = round(rng.uniform(7.5, 11.2), 2) if burst else round(rng.uniform(0.4, 2.1), 2)
            renames_s = round(rng.uniform(2.5, 4.4), 2) if burst else round(rng.uniform(0.0, 0.3), 2)
            entropy = round(rng.uniform(7.1, 7.6), 2) if burst else round(rng.uniform(3.9, 5.1), 2)
            rscore = rng.randint(68, 86) if burst else rng.randint(4, 24)
            rlevel = "High" if rscore >= 70 else "Low"
            samples.append(
                TelemetrySample(
                    organization_id=org_primary.id,
                    agent_id=ag.id,
                    recorded_at=t,
                    events_per_sec=events_s,
                    renames_per_sec=renames_s,
                    avg_entropy=entropy,
                    new_file_rate=round(rng.uniform(0.1, 0.6), 2),
                    extension_change_rate=renames_s,
                    ransom_note_count=1 if burst else 0,
                    process_name="python3" if ag.hostname == "demo-workstation-01" else "svchost_worker",
                    process_pid=20400 + step,
                    ml_probability=round(rscore / 100.0, 2),
                    risk_score=rscore,
                    risk_level=rlevel,
                    is_ransomware=False,
                )
            )
        db.add_all(samples)

        # Seed alert delivery audit logs
        for inc_item in incidents[:5]:
            db.add(
                AlertDeliveryLog(
                    organization_id=org_primary.id,
                    incident_id=inc_item.id,
                    channel="email",
                    recipient=settings.demo_owner_email,
                    status="logged" if not settings.smtp_enabled else "sent",
                    detail=f"Alert queued for {inc_item.severity.upper()} incident on {inc_item.detected_at.strftime('%Y-%m-%d %H:%M UTC')}",
                    created_at=inc_item.detected_at + timedelta(seconds=1),
                )
            )

        db.commit()
        logger.info("Seeded demo organizations, users, enrollment key, fleet (%d machines), and %d incidents.", len(agents), len(incidents))
    finally:
        db.close()


if __name__ == "__main__":
    seed_demo_data()
