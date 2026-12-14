from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.api.deps import get_db
from opensoar.auth.rbac import Permission, require_permission
from opensoar.config import settings
from opensoar.triage.config import TriageCatalog, load_catalog
from opensoar.triage.contracts import triage_plugins_supported
from opensoar.triage.policy import TriagePolicy, load_policy, save_policy

router = APIRouter(
    prefix="/ai/settings", tags=["ai settings"],
    dependencies=[Depends(require_permission(Permission.AI_MANAGE))],
)
DatabaseSession = Annotated[AsyncSession, Depends(get_db)]


@router.get("")
async def ai_settings(request: Request, session: DatabaseSession):
    policy = await load_policy(session)
    error = None
    try:
        catalog = await load_catalog(session)
    except ValueError as exc:
        catalog = TriageCatalog({}, None, None)
        error = str(exc)
    models = catalog.models
    return {
        "policy": policy,
        "default_agent": catalog.default_agent,
        "provider_source": catalog.provider_source,
        "agents": [
            {
                "id": profile.id,
                "description": profile.description,
                "default_model": models[0] if models else profile.model.removeprefix("openai:"),
                "tools": [tool.qualified_name for tool in profile.tools],
                "skills": [
                    {"id": skill.id, "description": skill.description}
                    for skill in profile.skills
                ],
            }
            for profile in catalog.profiles.values()
        ],
        "catalog_error": error,
        "mcp_endpoints": sorted(settings.ai_triage_mcp_endpoints),
        "supports_triage": (
            triage_plugins_supported() and not getattr(request.app.state, "tenant_access_validators", ())
        ),
    }


@router.put("/policy")
async def update_policy(policy: TriagePolicy, session: DatabaseSession):
    await save_policy(session, policy)
    return policy
