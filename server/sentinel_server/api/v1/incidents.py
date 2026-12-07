"""Incident timeline, filtering, status updates, one-click process stop, and CSV export."""

import csv
from datetime import datetime, timezone
import io
import json
from typing import List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import Agent, AgentCommand, Incident
from sentinel_server.schemas import (
    AgentCommandOut,
    IncidentOut,
    StopProcessRequest,
    UpdateIncidentStatusRequest,
)
from sentinel_server.security import OrgContext, get_org_context, require_role
from sentinel_server.services.ws_manager import ws_manager

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def _to_incident_out(inc: Incident, hostname: str) -> IncidentOut:
    return IncidentOut(
        id=inc.id,
        organization_id=inc.organization_id,
        agent_id=inc.agent_id,
        hostname=hostname,
        title=inc.title,
        severity=inc.severity,  # type: ignore[arg-type]
        risk_level=inc.risk_level or "High",  # type: ignore[arg-type]
        status=inc.status,  # type: ignore[arg-type]
        detection_layer=inc.detection_layer,  # type: ignore[arg-type]
        rule_reasons=json.loads(inc.rule_reasons_json or "[]"),
        ml_probability=inc.ml_probability,
        risk_score=inc.risk_score,
        model_version=inc.model_version,
        process_name=inc.process_name,
        process_pid=inc.process_pid,
        detected_processes=json.loads(inc.detected_processes_json or "[]"),
        features=json.loads(inc.features_json or "{}"),
        affected_files=json.loads(inc.affected_files_json or "[]"),
        response_actions=json.loads(inc.response_actions_json or "{}"),
        attack_started_at=inc.attack_started_at,
        detected_at=inc.detected_at,
        mtta_seconds=inc.mtta_seconds,
        resolved_at=inc.resolved_at,
    )


def _filtered_query(
    db: Session,
    org_id: str,
    agent_id: Optional[str],
    severity: Optional[str],
    risk_level: Optional[str],
    status_filter: Optional[str],
    date_from: Optional[datetime],
    date_to: Optional[datetime],
):
    q = db.query(Incident).filter(Incident.organization_id == org_id)
    if agent_id:
        q = q.filter(Incident.agent_id == agent_id)
    if severity:
        q = q.filter(Incident.severity == severity)
    if risk_level:
        q = q.filter(Incident.risk_level == risk_level)
    if status_filter:
        q = q.filter(Incident.status == status_filter)
    if date_from:
        q = q.filter(Incident.detected_at >= date_from)
    if date_to:
        q = q.filter(Incident.detected_at <= date_to)
    return q.order_by(Incident.detected_at.desc())


@router.get("", response_model=List[IncidentOut])
def list_incidents(
    agent_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    rows = _filtered_query(
        db, ctx.org_id, agent_id, severity, risk_level, status_filter, date_from, date_to
    ).offset(offset).limit(limit).all()

    agents = db.query(Agent).filter(Agent.organization_id == ctx.org_id).all()
    host_map = {a.id: a.hostname for a in agents}
    return [_to_incident_out(i, host_map.get(i.agent_id, "unknown")) for i in rows]


@router.get("/export")
def export_incidents_csv(
    agent_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    rows = _filtered_query(
        db, ctx.org_id, agent_id, severity, risk_level, status_filter, date_from, date_to
    ).limit(5000).all()
    agents = db.query(Agent).filter(Agent.organization_id == ctx.org_id).all()
    host_map = {a.id: a.hostname for a in agents}

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "incident_id",
            "detected_at",
            "hostname",
            "process_name",
            "process_pid",
            "risk_level",
            "severity",
            "status",
            "detection_layer",
            "risk_score",
            "ml_probability",
            "mtta_seconds",
            "events_per_sec",
            "renames_per_sec",
            "avg_entropy",
            "ransom_note_count",
            "affected_files_count",
            "title",
        ]
    )
    for inc in rows:
        feats = json.loads(inc.features_json or "{}")
        files = json.loads(inc.affected_files_json or "[]")
        writer.writerow(
            [
                inc.id,
                inc.detected_at.isoformat(),
                host_map.get(inc.agent_id, "unknown"),
                inc.process_name or "",
                inc.process_pid or "",
                inc.risk_level,
                inc.severity,
                inc.status,
                inc.detection_layer,
                inc.risk_score,
                inc.ml_probability,
                inc.mtta_seconds,
                feats.get("events_per_sec", 0),
                feats.get("renames_per_sec", 0),
                feats.get("avg_entropy", 0),
                feats.get("ransom_note_count", 0),
                len(files),
                inc.title,
            ]
        )

    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinel-incidents.csv"'},
    )


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: str,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == ctx.org_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    agent = db.query(Agent).filter(Agent.id == inc.agent_id).first()
    return _to_incident_out(inc, agent.hostname if agent else "unknown")


@router.patch("/{incident_id}", response_model=IncidentOut)
async def update_incident_status(
    incident_id: str,
    payload: UpdateIncidentStatusRequest,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == ctx.org_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    inc.status = payload.status
    if payload.status == "acknowledged":
        inc.acknowledged_by_user_id = ctx.user.id
    elif payload.status == "resolved":
        inc.resolved_at = datetime.now(timezone.utc)
        remaining_open = (
            db.query(Incident)
            .filter(
                Incident.agent_id == inc.agent_id,
                Incident.id != inc.id,
                Incident.status != "resolved",
            )
            .count()
        )
        if remaining_open == 0:
            agent_rec = db.query(Agent).filter(Agent.id == inc.agent_id).first()
            if agent_rec and agent_rec.status == "alert":
                agent_rec.status = "online"

    db.commit()
    db.refresh(inc)
    agent = db.query(Agent).filter(Agent.id == inc.agent_id).first()
    out = _to_incident_out(inc, agent.hostname if agent else "unknown")

    await ws_manager.broadcast_org(
        ctx.org_id,
        "incident.updated",
        {"incident_id": inc.id, "status": inc.status, "agent_id": inc.agent_id},
    )
    return out


@router.post("/{incident_id}/stop-process", response_model=AgentCommandOut, status_code=status.HTTP_201_CREATED)
async def stop_suspicious_process(
    incident_id: str,
    payload: Optional[StopProcessRequest] = Body(default=None),
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    """Dispatch a one-click command to the endpoint agent to terminate the suspicious PID."""
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == ctx.org_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    target_pid = (payload.pid if payload and payload.pid else None) or inc.process_pid
    if not target_pid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No process PID is associated with this incident",
        )

    cmd = AgentCommand(
        organization_id=ctx.org_id,
        agent_id=inc.agent_id,
        incident_id=inc.id,
        command_type="stop_process",
        target_pid=target_pid,
        target_process_name=inc.process_name,
        status="pending",
        result_message=f"Stop requested by {ctx.user.email}",
        requested_by_user_id=ctx.user.id,
    )
    db.add(cmd)

    resp_actions = json.loads(inc.response_actions_json or "{}")
    actions_taken = list(resp_actions.get("actions_taken", []))
    actions_taken.append(
        f"Operator {ctx.user.email} issued stop command for {inc.process_name or 'process'} (PID {target_pid})"
    )
    resp_actions["actions_taken"] = actions_taken
    inc.response_actions_json = json.dumps(resp_actions)
    if inc.status == "open":
        inc.status = "acknowledged"
        inc.acknowledged_by_user_id = ctx.user.id

    db.commit()
    db.refresh(cmd)

    await ws_manager.broadcast_org(
        ctx.org_id,
        "command.queued",
        {
            "command_id": cmd.id,
            "incident_id": inc.id,
            "agent_id": inc.agent_id,
            "target_pid": cmd.target_pid,
            "target_process_name": cmd.target_process_name,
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


@router.post("/{incident_id}/backup", response_model=AgentCommandOut, status_code=status.HTTP_201_CREATED)
async def backup_incident_folder(
    incident_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    """Dispatch a one-click command to back up untouched files on the affected endpoint."""
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == ctx.org_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    cmd = AgentCommand(
        organization_id=ctx.org_id,
        agent_id=inc.agent_id,
        incident_id=inc.id,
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


@router.get("/{incident_id}/commands", response_model=List[AgentCommandOut])
def list_incident_commands(
    incident_id: str,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    cmds = (
        db.query(AgentCommand)
        .filter(AgentCommand.incident_id == incident_id, AgentCommand.organization_id == ctx.org_id)
        .order_by(AgentCommand.created_at.desc())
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
