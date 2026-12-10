from pathlib import Path
from typing import Annotated
from uuid import UUID

from asyncpg import PostgresError
from fastapi import APIRouter, Depends, HTTPException, Request
from kombu.exceptions import OperationalError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.api.deps import get_db
from opensoar.auth.rbac import Permission, require_permission
from opensoar.config import settings
from opensoar.models.analyst import Analyst
from opensoar.models.incident import Incident
from opensoar.triage.contracts import (
    AgentId,
    TriageInput,
    has_triage_permissions,
    triage_plugins_supported,
)
from opensoar.worker.queue import enqueue_triage, run_id_for

router = APIRouter(prefix="/incidents", tags=["incidents"])
DatabaseSession = Annotated[AsyncSession, Depends(get_db)]
TriageAnalyst = Annotated[Analyst, Depends(require_permission(Permission.AI_USE))]


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: AgentId | None = None


async def _target(
    incident_id: UUID,
    request: Request,
    session: AsyncSession,
    analyst: Analyst,
) -> Incident:
    if (
        not has_triage_permissions(analyst.role)
        or getattr(request.app.state, "tenant_access_validators", ())
        or not triage_plugins_supported()
    ):
        raise HTTPException(403, "AI triage is unavailable for this account or deployment")
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


def _catalog():
    from opensoar.triage.config import TriageConfigError, load_profiles

    if not settings.triage_agent_dir:
        return {}, None
    try:
        profiles = load_profiles(Path(settings.triage_agent_dir))
    except TriageConfigError:
        raise HTTPException(503, "AI triage configuration is invalid") from None
    default = settings.triage_default_agent or next(iter(sorted(profiles)), None)
    if default is not None and default not in profiles:
        raise HTTPException(503, "The default AI triage assistant is unknown")
    return profiles, default


@router.get("/{incident_id}/triage/agents")
async def list_triage_agents(
    incident_id: UUID,
    request: Request,
    session: DatabaseSession,
    analyst: TriageAnalyst,
):
    incident = await _target(incident_id, request, session, analyst)
    if incident.status == "closed" or incident.archived_at is not None:
        return {"agents": [], "default_agent": None}
    profiles, default = _catalog()
    return {
        "agents": [
            {"id": agent_id, "description": profiles[agent_id].description}
            for agent_id in sorted(profiles)
        ],
        "default_agent": default,
    }


@router.post("/{incident_id}/triage", status_code=202)
async def submit_triage(
    incident_id: UUID,
    body: TriageRequest,
    request: Request,
    session: DatabaseSession,
    analyst: TriageAnalyst,
):
    incident = await _target(incident_id, request, session, analyst)
    if incident.status == "closed" or incident.archived_at is not None:
        raise HTTPException(409, "AI triage requires an open, unarchived incident")
    profiles, default = _catalog()
    if not default or not settings.openai_api_key:
        raise HTTPException(503, "AI triage is not configured")
    agent_id = body.agent_id or default
    if agent_id not in profiles:
        raise HTTPException(422, "Unknown AI triage assistant")
    try:
        submission_id = await enqueue_triage(
            session,
            TriageInput(incident_id=incident_id, requester_id=analyst.id, agent_id=agent_id),
        )
        if settings.queue_backend == "postgres":
            await session.commit()
    except (OSError, OperationalError, PostgresError, SQLAlchemyError):
        raise HTTPException(503, "Could not queue AI triage") from None
    return {"submission_id": submission_id, "run_id": run_id_for(submission_id)}
