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
from opensoar.triage.config import load_catalog
from opensoar.triage.contracts import (
    AgentId,
    ModelId,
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
    model: ModelId | None = None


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


async def _catalog(session: AsyncSession):
    try:
        return await load_catalog(session)
    except ValueError as exc:
        raise HTTPException(503, str(exc)) from None


@router.get("/{incident_id}/triage/agents")
async def list_triage_agents(
    incident_id: UUID,
    request: Request,
    session: DatabaseSession,
    analyst: TriageAnalyst,
):
    incident = await _target(incident_id, request, session, analyst)
    if incident.archived_at is not None:
        return {"agents": [], "default_agent": None}
    catalog = await _catalog(session)
    if not catalog.provider_source:
        return {"agents": [], "default_agent": None}
    return {
        "agents": [
            {"id": profile.id, "description": profile.description}
            for profile in catalog.profiles.values()
        ],
        "default_agent": catalog.default_agent,
        **({"models": catalog.models} if catalog.models else {}),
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
    if incident.archived_at is not None:
        raise HTTPException(409, "AI triage requires an unarchived incident")
    catalog = await _catalog(session)
    if not catalog.default_agent or not catalog.provider_source:
        raise HTTPException(503, "AI triage is not configured")
    agent_id = body.agent_id or catalog.default_agent
    if agent_id not in catalog.profiles:
        raise HTTPException(422, "Unknown AI triage assistant")
    if body.model is not None and body.model not in catalog.models:
        raise HTTPException(422, "Unknown AI triage model")
    try:
        submission_id = await enqueue_triage(
            session,
            TriageInput(
                incident_id=incident_id, requester_id=analyst.id, agent_id=agent_id,
                model=body.model,
            ),
        )
        if settings.queue_backend == "postgres":
            await session.commit()
    except (OSError, OperationalError, PostgresError, SQLAlchemyError):
        raise HTTPException(503, "Could not queue AI triage") from None
    return {"submission_id": submission_id, "run_id": run_id_for(submission_id)}
