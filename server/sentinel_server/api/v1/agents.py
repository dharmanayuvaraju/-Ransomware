"""Agent enrollment, heartbeats, command polling, and endpoint inventory endpoints."""

from datetime import datetime, timezone
import json
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import Agent, AgentCommand, EnrollmentKey, Incident, Organization
from sentinel_server.schemas import (
    AgentCommandOut,
    AgentEnrollRequest,
    AgentEnrollResponse,
    AgentHeartbeatRequest,
    AgentOut,
    CommandAckRequest,
)
from sentinel_server.security import (
    OrgContext,
    generate_api_token,
    get_current_agent,
    get_org_context,
    hash_secret_token,
    require_role,
)
from sentinel_server.services.stats import compute_effective_agent_status
from sentinel_server.services.ws_manager import ws_manager

router = APIRouter(prefix="/agents", tags=["Agents"])


def _to_agent_out(agent: Agent, open_incidents: int) -> AgentOut:
    return AgentOut(
        id=agent.id,
        organization_id=agent.organization_id,
        hostname=agent.hostname,
        os=agent.os,
        agent_version=agent.agent_version,
        model_version=getattr(agent, "model_version", "unloaded") or "unloaded",
        watched_path=agent.watched_path,
        api_key_prefix=agent.api_key_prefix,
        status=compute_effective_agent_status(agent, open_incidents),  # type: ignore[arg-type]
        last_heartbeat_at=agent.last_heartbeat_at,
        created_at=agent.created_at,
        open_incidents=open_incidents,
    )


@router.post("/enroll", response_model=AgentEnrollResponse, status_code=status.HTTP_201_CREATED)
async def enroll_agent(payload: AgentEnrollRequest, db: Session = Depends(get_db)):
    key_digest = hash_secret_token(payload.enrollment_key.strip())
    enrollment = db.query(EnrollmentKey).filter(EnrollmentKey.key_hash == key_digest).first()
    if not enrollment or enrollment.revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked enrollment key")

    if enrollment.expires_at is not None:
        exp = enrollment.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Enrollment key has expired")

    org = db.query(Organization).filter(Organization.id == enrollment.organization_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    raw_api_key = generate_api_token("snl_agent")
    agent = Agent(
        organization_id=org.id,
        hostname=payload.hostname.strip(),
        os=payload.os.strip(),
        agent_version=payload.agent_version.strip(),
        watched_path=payload.watched_path.strip(),
        api_key_prefix=raw_api_key[:16],
        api_key_hash=hash_secret_token(raw_api_key),
        status="online",
        last_heartbeat_at=datetime.now(timezone.utc),
    )
    enrollment.used_count += 1
    db.add(agent)
    db.commit()
    db.refresh(agent)

    await ws_manager.broadcast_org(
        org.id,
        "agent.enrolled",
        {"agent_id": agent.id, "hostname": agent.hostname, "os": agent.os, "status": "online"},
    )

    return AgentEnrollResponse(
        agent_id=agent.id,
        organization_id=org.id,
        organization_name=org.name,
        hostname=agent.hostname,
        api_key=raw_api_key,
    )


@router.post("/heartbeat")
async def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    agent.last_heartbeat_at = datetime.now(timezone.utc)
    if agent.status != "alert":
        agent.status = payload.status
    if payload.os:
        agent.os = payload.os
    if payload.agent_version:
        agent.agent_version = payload.agent_version
    if payload.model_version:
        agent.model_version = payload.model_version
    if payload.watched_path:
        agent.watched_path = payload.watched_path
    db.commit()

    await ws_manager.broadcast_org(
        agent.organization_id,
        "agent.heartbeat",
        {
            "agent_id": agent.id,
            "hostname": agent.hostname,
            "status": agent.status,
            "last_heartbeat_at": agent.last_heartbeat_at.isoformat(),
        },
    )
    return {"ok": True, "agent_id": agent.id, "status": agent.status}


@router.get("/commands", response_model=List[AgentCommandOut])
def poll_agent_commands(
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    """Return pending remote containment commands assigned to this endpoint agent."""
    cmds = (
        db.query(AgentCommand)
        .filter(AgentCommand.agent_id == agent.id, AgentCommand.status == "pending")
        .order_by(AgentCommand.created_at.asc())
        .all()
    )
    return [
        AgentCommandOut(
            id=c.id,
            incident_id=c.incident_id,
            command_type=c.command_type,
            target_pid=c.target_pid,
            target_process_name=c.target_process_name,
            status=c.status,
            result_message=c.result_message,
            created_at=c.created_at,
            executed_at=c.executed_at,
        )
        for c in cmds
    ]


@router.post("/commands/{command_id}/ack", response_model=AgentCommandOut)
async def acknowledge_agent_command(
    command_id: str,
    payload: CommandAckRequest,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    """Confirm execution of a remote process-stop command and update the incident audit trail."""
    cmd = (
        db.query(AgentCommand)
        .filter(AgentCommand.id == command_id, AgentCommand.agent_id == agent.id)
        .first()
    )
    if not cmd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Command not found")

    cmd.status = "executed" if payload.success else "failed"
    cmd.result_message = payload.result_message
    cmd.executed_at = datetime.now(timezone.utc)

    if cmd.incident_id:
        inc = db.query(Incident).filter(Incident.id == cmd.incident_id).first()
        if inc:
            resp_actions = json.loads(inc.response_actions_json or "{}")
            actions_taken = list(resp_actions.get("actions_taken", []))
            actions_taken.append(payload.result_message)
            resp_actions["actions_taken"] = actions_taken
            if cmd.command_type == "stop_process":
                resp_actions["process_stopped"] = payload.success
                resp_actions["stopped_pid"] = cmd.target_pid
                resp_actions["stop_result"] = payload.result_message
            elif cmd.command_type == "backup_now" and payload.success:
                resp_actions["backup_created"] = True
            inc.response_actions_json = json.dumps(resp_actions)

    if cmd.command_type == "restore_sandbox" and payload.success:
        agent.status = "online"

    db.commit()
    db.refresh(cmd)

    event_name = {
        "stop_process": "process.stopped",
        "backup_now": "backup.completed",
        "restore_sandbox": "sandbox.restored",
    }.get(cmd.command_type, "command.executed")

    await ws_manager.broadcast_org(
        agent.organization_id,
        event_name,
        {
            "command_id": cmd.id,
            "command_type": cmd.command_type,
            "incident_id": cmd.incident_id,
            "agent_id": agent.id,
            "hostname": agent.hostname,
            "target_pid": cmd.target_pid,
            "target_process_name": cmd.target_process_name,
            "success": payload.success,
            "result_message": payload.result_message,
        },
    )

    return AgentCommandOut(
        id=cmd.id,
        incident_id=cmd.incident_id,
        command_type=cmd.command_type,
        target_pid=cmd.target_pid,
        target_process_name=cmd.target_process_name,
        status=cmd.status,
        result_message=cmd.result_message,
        created_at=cmd.created_at,
        executed_at=cmd.executed_at,
    )


@router.get("", response_model=List[AgentOut])
def list_agents(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)):
    agents = (
        db.query(Agent)
        .filter(Agent.organization_id == ctx.org_id)
        .order_by(Agent.created_at.desc())
        .all()
    )
    open_incidents = (
        db.query(Incident)
        .filter(Incident.organization_id == ctx.org_id, Incident.status != "resolved")
        .all()
    )
    counts = {}
    for inc in open_incidents:
        counts[inc.agent_id] = counts.get(inc.agent_id, 0) + 1
    return [_to_agent_out(a, counts.get(a.id, 0)) for a in agents]


@router.get("/{agent_id}", response_model=AgentOut)
def get_agent(agent_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.org_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    open_count = (
        db.query(Incident)
        .filter(Incident.agent_id == agent.id, Incident.status != "resolved")
        .count()
    )
    return _to_agent_out(agent, open_count)


@router.post("/{agent_id}/reset-status", response_model=AgentOut)
async def reset_agent_status(
    agent_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.org_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    agent.status = "online"
    agent.last_heartbeat_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(agent)

    open_count = (
        db.query(Incident)
        .filter(Incident.agent_id == agent.id, Incident.status != "resolved")
        .count()
    )
    out = _to_agent_out(agent, open_count)
    await ws_manager.broadcast_org(
        ctx.org_id,
        "agent.updated",
        {"agent_id": agent.id, "hostname": agent.hostname, "status": out.status},
    )
    return out


@router.post("/{agent_id}/backup", response_model=AgentCommandOut, status_code=status.HTTP_201_CREATED)
async def queue_agent_backup(
    agent_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.org_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    cmd = AgentCommand(
        organization_id=ctx.org_id,
        agent_id=agent.id,
        command_type="backup_now",
        target_pid=0,
        target_process_name="local_backup",
        status="pending",
        result_message=f"Backup requested by {ctx.user.email}",
        requested_by_user_id=ctx.user.id,
    )
    db.add(cmd)
    db.commit()
    db.refresh(cmd)
    return AgentCommandOut(
        id=cmd.id,
        incident_id=cmd.incident_id,
        command_type=cmd.command_type,
        target_pid=cmd.target_pid,
        target_process_name=cmd.target_process_name,
        status=cmd.status,
        result_message=cmd.result_message,
        created_at=cmd.created_at,
        executed_at=cmd.executed_at,
    )


@router.post("/{agent_id}/restore-sandbox", response_model=AgentCommandOut, status_code=status.HTTP_201_CREATED)
async def queue_restore_sandbox(
    agent_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.org_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    cmd = AgentCommand(
        organization_id=ctx.org_id,
        agent_id=agent.id,
        command_type="restore_sandbox",
        target_pid=0,
        target_process_name="sandbox_restore",
        status="pending",
        result_message=f"Sandbox restore requested by {ctx.user.email}",
        requested_by_user_id=ctx.user.id,
    )
    db.add(cmd)
    db.commit()
    db.refresh(cmd)
    return AgentCommandOut(
        id=cmd.id,
        incident_id=cmd.incident_id,
        command_type=cmd.command_type,
        target_pid=cmd.target_pid,
        target_process_name=cmd.target_process_name,
        status=cmd.status,
        result_message=cmd.result_message,
        created_at=cmd.created_at,
        executed_at=cmd.executed_at,
    )


@router.delete("/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_agent(
    agent_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.organization_id == ctx.org_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    db.delete(agent)
    db.commit()
