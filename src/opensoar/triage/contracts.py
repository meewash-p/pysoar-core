from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints

from opensoar.auth.rbac import Permission, has_permission
from opensoar.plugins import iter_plugin_entry_points

TRIAGE_TRIGGER = "incident_triage"
# Keep the broker payload readable by existing workers during upgrades.
TRIAGE_QUEUE_NAME = "agent_triage"
TRIAGE_PERMISSIONS = (
    Permission.AI_USE,
    Permission.PLAYBOOKS_EXECUTE,
    Permission.INCIDENTS_UPDATE,
    Permission.INCIDENTS_READ,
    Permission.ALERTS_READ,
    Permission.OBSERVABLES_READ,
)

AgentId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")]
MODEL_ID_PATTERN = r"[A-Za-z0-9@][A-Za-z0-9_./:-]{0,149}"
ModelId = Annotated[str, StringConstraints(pattern=f"^{MODEL_ID_PATTERN}$")]


class TriageInput(BaseModel):
    """Worker input created by the authenticated incident triage route."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID
    requester_id: UUID
    agent_id: AgentId
    model: ModelId | None = None


def has_triage_permissions(role: str) -> bool:
    return all(has_permission(role, permission) for permission in TRIAGE_PERMISSIONS)


def triage_plugins_supported() -> bool:
    # The worker cannot authorize incident evidence against request-scoped plugin policies.
    return not any(iter_plugin_entry_points())
