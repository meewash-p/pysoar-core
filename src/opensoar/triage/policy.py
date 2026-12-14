from uuid import UUID

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.models.integration import IntegrationInstance

POLICY_TYPE = "ai_triage_policy"
POLICY_ID = UUID("f0daadd2-0073-4f34-883f-7c60c4399971")


class TriagePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity_updates: bool = True


async def load_policy(session: AsyncSession) -> TriagePolicy:
    config = await session.scalar(
        select(IntegrationInstance.config).where(
            IntegrationInstance.id == POLICY_ID,
            IntegrationInstance.integration_type == POLICY_TYPE,
        )
    )
    return TriagePolicy(severity_updates=(config or {}).get("severity_updates", True))


async def save_policy(session: AsyncSession, policy: TriagePolicy) -> None:
    values = policy.model_dump()
    await session.execute(
        insert(IntegrationInstance)
        .values(id=POLICY_ID, integration_type=POLICY_TYPE, name="AI policy", config=values)
        .on_conflict_do_update(
            index_elements=[IntegrationInstance.id],
            set_={"config": values},
            where=IntegrationInstance.integration_type == POLICY_TYPE,
        )
    )
    await session.commit()
