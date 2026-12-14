from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.api.deps import get_db
from opensoar.auth.rbac import Permission, require_permission
from opensoar.integrations.loader import IntegrationLoader
from opensoar.integrations.ai_triage_mcp import AiTriageMcp, AiTriageMcpConfig
from opensoar.integrations.ai_triage_provider import (
    AiTriageProvider,
    provider_settings,
    with_saved_provider_key,
)
from opensoar.models.analyst import Analyst
from opensoar.models.integration import IntegrationInstance
from opensoar.plugins import apply_tenant_access_query, enforce_tenant_access
from opensoar.schemas.integration import (
    IntegrationCreate,
    IntegrationResponse,
    IntegrationUpdate,
)
from opensoar.triage.policy import POLICY_TYPE

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/integrations", tags=["integrations"])

_AI_CONNECTIONS = {
    **dict.fromkeys(AiTriageProvider.integration_types, AiTriageProvider),
    **dict.fromkeys(AiTriageMcp.integration_types, AiTriageMcp),
}


async def _ai_scope(request: Request) -> None:
    request.state.ai_connection_settings = True


ai_connections_router = APIRouter(
    prefix="/ai/settings/connections",
    tags=["ai settings"],
    dependencies=[Depends(require_permission(Permission.AI_MANAGE)), Depends(_ai_scope)],
)


def _connection_query(request: Request):
    query = select(IntegrationInstance)
    if getattr(request.state, "ai_connection_settings", False):
        return query.where(
            IntegrationInstance.integration_type.in_(_AI_CONNECTIONS),
            IntegrationInstance.partner.is_(None),
            IntegrationInstance.tenant_id.is_(None),
        )
    return query.where(IntegrationInstance.integration_type.not_in([*_AI_CONNECTIONS, POLICY_TYPE]))

# Singleton loader — discovered once, reused
_loader = IntegrationLoader()


def _get_loader() -> IntegrationLoader:
    if not _loader.available_types():
        _loader.discover_builtin()
    return _loader


@router.get("/types")
async def list_available_types():
    """Return all available integration types with metadata."""
    loader = _get_loader()
    return loader.available_types_detail()


def _validate_triage_integration(integration: IntegrationInstance) -> None:
    connector = _AI_CONNECTIONS.get(integration.integration_type)
    if connector is None:
        return
    if integration.partner is not None or integration.tenant_id is not None:
        raise HTTPException(422, "AI triage integrations must be global")
    try:
        if connector is AiTriageMcp and not integration.enabled:
            AiTriageMcpConfig.model_validate(integration.config)
        elif connector is not AiTriageProvider or integration.enabled:
            connector(integration.config)
    except ValidationError:
        raise HTTPException(422, "Invalid MCP configuration. Check the sample config.") from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


def _response(integration: IntegrationInstance) -> IntegrationResponse:
    response = IntegrationResponse.model_validate(integration)
    connector = _AI_CONNECTIONS.get(integration.integration_type)
    if connector is AiTriageProvider:
        response.provider_config = provider_settings(integration.config)
    if connector is AiTriageMcp:
        try:
            response.mcp_config = AiTriageMcpConfig.model_validate(
                integration.config
            ).model_dump(mode="json", exclude_none=True)
        except ValidationError:
            pass
    return response


class ModelDiscoveryRequest(BaseModel):
    config: dict
    connection_id: uuid.UUID | None = None


@ai_connections_router.post("/models")
async def discover_provider_models(
    data: ModelDiscoveryRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.AI_MANAGE)),
):
    config = data.config
    try:
        if data.connection_id is not None:
            row = await session.scalar(_connection_query(request).where(
                IntegrationInstance.id == data.connection_id,
                IntegrationInstance.integration_type.in_(AiTriageProvider.integration_types),
            ))
            if row is None:
                raise HTTPException(404, "AI provider not found")
            await enforce_tenant_access(
                request.app, resource=row, resource_type="integration", action="health",
                analyst=analyst, request=request, session=session,
            )
            config = with_saved_provider_key(config, row.config)
        provider = AiTriageProvider(config, discovery=True)
        await session.rollback()
        models, source = await provider.list_models()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"models": models, "source": source}


@ai_connections_router.get("", response_model=list[IntegrationResponse])
@router.get("", response_model=list[IntegrationResponse])
async def list_integrations(
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_READ)),
):
    query = _connection_query(request).order_by(IntegrationInstance.name)
    query = await apply_tenant_access_query(
        request.app,
        query=query,
        resource_type="integration",
        action="list",
        analyst=analyst,
        request=request,
        session=session,
    )
    result = await session.execute(query)
    integrations = result.scalars().all()
    return [_response(i) for i in integrations]


@ai_connections_router.post("", response_model=IntegrationResponse, status_code=201)
@router.post("", response_model=IntegrationResponse, status_code=201)
async def create_integration(
    data: IntegrationCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_MANAGE)),
):
    is_ai = getattr(request.state, "ai_connection_settings", False)
    if data.integration_type == POLICY_TYPE or is_ai != (data.integration_type in _AI_CONNECTIONS):
        raise HTTPException(422, "Select a connection type supported by these settings")
    integration = IntegrationInstance(
        integration_type=data.integration_type,
        name=data.name,
        partner=data.partner,
        tenant_id=data.tenant_id,
        config=data.config,
        enabled=data.enabled,
    )
    await enforce_tenant_access(
        request.app,
        resource=integration,
        resource_type="integration",
        action="create",
        analyst=analyst,
        request=request,
        session=session,
    )
    _validate_triage_integration(integration)
    session.add(integration)
    await session.commit()
    await session.refresh(integration)
    return _response(integration)


@ai_connections_router.get("/{integration_id}", response_model=IntegrationResponse)
@router.get("/{integration_id}", response_model=IntegrationResponse)
async def get_integration(
    integration_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_READ)),
):
    result = await session.execute(
        _connection_query(request).where(IntegrationInstance.id == integration_id)
    )
    integration = result.scalar_one_or_none()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")
    await enforce_tenant_access(
        request.app,
        resource=integration,
        resource_type="integration",
        action="read",
        analyst=analyst,
        request=request,
        session=session,
    )
    return _response(integration)


@ai_connections_router.patch("/{integration_id}", response_model=IntegrationResponse)
@router.patch("/{integration_id}", response_model=IntegrationResponse)
async def update_integration(
    integration_id: uuid.UUID,
    update: IntegrationUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_MANAGE)),
):
    result = await session.execute(
        _connection_query(request).where(IntegrationInstance.id == integration_id).with_for_update()
    )
    integration = result.scalar_one_or_none()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    update_data = update.model_dump(exclude_unset=True)
    config = update_data.get("config")
    if _AI_CONNECTIONS.get(integration.integration_type) is AiTriageProvider and isinstance(config, dict):
        try:
            update_data["config"] = with_saved_provider_key(config, integration.config)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    for field, value in update_data.items():
        setattr(integration, field, value)
    await enforce_tenant_access(
        request.app,
        resource=integration,
        resource_type="integration",
        action="update",
        analyst=analyst,
        request=request,
        session=session,
    )

    _validate_triage_integration(integration)
    await session.commit()
    await session.refresh(integration)
    return _response(integration)


@ai_connections_router.delete("/{integration_id}")
@router.delete("/{integration_id}")
async def delete_integration(
    integration_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_MANAGE)),
):
    result = await session.execute(
        _connection_query(request).where(IntegrationInstance.id == integration_id)
    )
    integration = result.scalar_one_or_none()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")
    await enforce_tenant_access(
        request.app,
        resource=integration,
        resource_type="integration",
        action="delete",
        analyst=analyst,
        request=request,
        session=session,
    )

    await session.delete(integration)
    await session.commit()
    return {"detail": "Integration deleted"}


@ai_connections_router.post("/{integration_id}/health")
@router.post("/{integration_id}/health")
async def check_integration_health(
    integration_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    analyst: Analyst = Depends(require_permission(Permission.INTEGRATIONS_MANAGE)),
):
    """Run a health check on an integration and persist the result."""
    result = await session.execute(
        _connection_query(request).where(IntegrationInstance.id == integration_id)
    )
    integration = result.scalar_one_or_none()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")
    await enforce_tenant_access(
        request.app,
        resource=integration,
        resource_type="integration",
        action="health",
        analyst=analyst,
        request=request,
        session=session,
    )

    ai_connection = _AI_CONNECTIONS.get(integration.integration_type)
    connector_cls = _get_loader().get_connector(integration.integration_type) if not ai_connection else None

    if ai_connection is None and connector_cls is None:
        health_status = "unhealthy"
        message = f"Integration type '{integration.integration_type}' not supported"
        details = None
    else:
        try:
            if ai_connection is not None:
                check = await ai_connection(integration.config).health_check()
            else:
                connector = connector_cls(integration.config)
                await connector.connect()
                try:
                    check = await connector.health_check()
                finally:
                    await connector.disconnect()
            health_status = "healthy" if check.healthy else "unhealthy"
            message = check.message
            details = check.details
        # Health checks probe third-party services over HTTP/SMTP/etc.
        # Network errors (OSError), malformed config (ValueError / KeyError),
        # connector runtime errors (RuntimeError) and timeouts all map to
        # "unhealthy" in the UI. Programming errors still surface.
        except (
            OSError,
            ValueError,
            KeyError,
            RuntimeError,
            TimeoutError,
        ) as e:
            health_status = "unhealthy"
            message = str(e)
            details = None
            logger.warning(f"Health check failed for {integration.name}: {e}")

    integration.health_status = health_status
    integration.last_health_check = datetime.now(timezone.utc)
    await session.commit()

    return {
        "healthy": health_status == "healthy",
        "message": message,
        "details": details,
    }
