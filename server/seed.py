"""Idempotent database seed script for instant product exploration after launch."""

from datetime import datetime, timedelta, timezone
import json
import logging
import os
import secrets

from sentinel_server.config import get_settings
from sentinel_server.database import SessionLocal, init_db
from sentinel_server.models import (
    Agent,
    EnrollmentKey,
    Incident,
    NotificationSetting,
    Organization,
    OrganizationMembership,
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
        demo_agent = Agent(
            organization_id=org_primary.id,
            hostname="demo-workstation-01",
            os="Linux 6.6 (Container)",
            agent_version="1.0.0",
            watched_path="/sandbox",
            api_key_prefix=agent_raw[:16],
            api_key_hash=hash_secret_token(agent_raw),
            status="online",
            last_heartbeat_at=now,
        )
        secondary_agent = Agent(
            organization_id=org_primary.id,
            hostname="fin-erp-srv-02",
            os="Windows Server 2022",
            agent_version="1.0.0",
            watched_path="C:\\Shares\\Finance",
            api_key_prefix="snl_agent_fincorp",
            api_key_hash=hash_secret_token(f"snl_agent_{secrets.token_hex(16)}"),
            status="online",
            last_heartbeat_at=now - timedelta(seconds=12),
        )
        db.add_all([demo_agent, secondary_agent])
        db.flush()

        # Seed two historical resolved incidents so charts & MTTA show realistic baseline data
        inc1_time = now - timedelta(days=2, hours=4)
        inc2_time = now - timedelta(days=1, hours=2)
        db.add_all(
            [
                Incident(
                    organization_id=org_primary.id,
                    agent_id=secondary_agent.id,
                    title="Resolved simulation drill on fin-erp-srv-02 (4.2 renames/s, entropy 7.81)",
                    severity="critical",
                    risk_level="High",
                    status="resolved",
                    detection_layer="both",
                    rule_reasons_json=json.dumps(
                        [
                            "Ransom note drop detected (HOW_TO_DECRYPT.txt) across 1 folder(s)",
                            "Rapid renames (4.20/s) combined with high Shannon entropy (7.81 bits/byte)",
                        ]
                    ),
                    ml_probability=0.96,
                    risk_score=96,
                    model_version="v1.0.0",
                    process_name="python.exe",
                    process_pid=48210,
                    detected_processes_json=json.dumps(
                        [{"name": "python.exe", "pid": 48210, "event_count": 48}]
                    ),
                    features_json=json.dumps(
                        {
                            "events_per_sec": 9.6,
                            "renames_per_sec": 4.2,
                            "avg_entropy": 7.81,
                            "new_file_rate": 0.2,
                            "extension_change_rate": 4.2,
                            "ransom_note_count": 1,
                            "total_events": 48,
                        }
                    ),
                    affected_files_json=json.dumps(["Q1_ledger.xlsx.locked", "payroll_2026.csv.locked"]),
                    response_actions_json=json.dumps(
                        {
                            "folder_locked": True,
                            "backup_created": True,
                            "files_backed_up": 18,
                            "files_locked": 20,
                            "actions_taken": [
                                "Backed up 18 untouched files",
                                "Locked protected directory read-only",
                            ],
                        }
                    ),
                    attack_started_at=inc1_time - timedelta(seconds=2.4),
                    detected_at=inc1_time,
                    mtta_seconds=2.4,
                    resolved_at=inc1_time + timedelta(minutes=12),
                ),
                Incident(
                    organization_id=org_primary.id,
                    agent_id=demo_agent.id,
                    title="Resolved baseline anomaly check on demo-workstation-01 (2.8 renames/s, entropy 7.45)",
                    severity="high",
                    risk_level="High",
                    status="resolved",
                    detection_layer="ml",
                    rule_reasons_json=json.dumps([]),
                    ml_probability=0.84,
                    risk_score=84,
                    model_version="v1.0.0",
                    process_name="python3",
                    process_pid=12405,
                    detected_processes_json=json.dumps(
                        [{"name": "python3", "pid": 12405, "event_count": 32}]
                    ),
                    features_json=json.dumps(
                        {
                            "events_per_sec": 6.4,
                            "renames_per_sec": 2.8,
                            "avg_entropy": 7.45,
                            "new_file_rate": 0.4,
                            "extension_change_rate": 2.6,
                            "ransom_note_count": 0,
                            "total_events": 32,
                        }
                    ),
                    affected_files_json=json.dumps(["draft_contract.docx.locked"]),
                    response_actions_json=json.dumps(
                        {
                            "folder_locked": True,
                            "backup_created": True,
                            "files_backed_up": 23,
                            "files_locked": 24,
                            "actions_taken": [
                                "Backed up 23 untouched files",
                                "Locked protected directory read-only",
                            ],
                        }
                    ),
                    attack_started_at=inc2_time - timedelta(seconds=1.8),
                    detected_at=inc2_time,
                    mtta_seconds=1.8,
                    resolved_at=inc2_time + timedelta(minutes=6),
                ),
            ]
        )

        db.commit()
        logger.info("Seeded demo organizations, users, enrollment key, and demo machines.")
    finally:
        db.close()


if __name__ == "__main__":
    seed_demo_data()
