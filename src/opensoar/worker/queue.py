"""The PostgreSQL queue boundary; Celery remains the default for old installs."""
from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.config import settings
from opensoar.triage.contracts import TRIAGE_QUEUE_NAME, TriageInput

HOT_ENTRYPOINT = "opensoar.hot"
BACKGROUND_ENTRYPOINT = "opensoar.background"
QUEUE_SETTINGS = {"db_schema": "opensoar_queue", "prefix": "os_"}


class JobEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    kind: Literal["playbook", "playbook_sequence", "enrichment"]
    submission_id: uuid.UUID
    alert_id: uuid.UUID | None = None
    playbook_name: str | None = None
    playbook_names: list[str] | None = None
    observable_id: uuid.UUID | None = None
    observable_type: str | None = None
    observable_value: str | None = None
    partner: str | None = None
    triage_input: TriageInput | None = None

    @model_validator(mode="after")
    def validate_kind(self) -> JobEnvelope:
        if self.triage_input is not None and (
            self.kind != "playbook" or self.playbook_name != TRIAGE_QUEUE_NAME or self.alert_id
        ):
            raise ValueError("Triage input is only valid for incident triage")
        if self.kind == "playbook" and not self.playbook_name:
            raise ValueError("playbook_name is required for playbook jobs")
        if self.kind == "playbook_sequence" and not self.playbook_names:
            raise ValueError("playbook_names is required for sequence jobs")
        if self.kind == "enrichment" and not all(
            (self.observable_id, self.observable_type, self.observable_value)
        ):
            raise ValueError("enrichment jobs require observable details")
        return self


def entrypoint_for(priority: str) -> str:
    return BACKGROUND_ENTRYPOINT if priority == "low" else HOT_ENTRYPOINT


def priority_for(priority: str) -> int:
    return 10 if priority == "high" else 0


def run_id_for(submission_id: uuid.UUID, position: int = 1) -> uuid.UUID:
    if position < 1:
        raise ValueError("sequence positions start at 1")
    return uuid.uuid5(submission_id, str(position))


def _queue_settings():
    from pgqueuer.domain.settings import DBSettings

    return DBSettings(**QUEUE_SETTINGS)


async def enqueue(
    session: AsyncSession,
    envelope: JobEnvelope,
    *,
    priority: str = "default",
    dedupe_key: str | None = None,
) -> str | None:
    """Enqueue in the caller's PostgreSQL transaction."""
    from pgqueuer import Queries

    async with session.begin_nested():
        # Start SQLAlchemy's transaction before PgQueuer uses the same asyncpg connection.
        await session.execute(text("SELECT 1"))
        raw = await session.connection()
        driver = (await raw.get_raw_connection()).driver_connection
        exclude = None
        if envelope.triage_input is None:
            exclude = {"triage_input": True}
        elif envelope.triage_input.model is None:
            exclude = {"triage_input": {"model"}}
        jobs = await Queries.from_asyncpg_connection(
            driver, settings=_queue_settings()
        ).enqueue(
            entrypoint_for(priority),
            envelope.model_dump_json(exclude=exclude).encode(),
            priority=priority_for(priority),
            dedupe_key=dedupe_key,
            on_conflict="skip" if dedupe_key else "raise",
        )
    return str(envelope.submission_id) if jobs[0] is not None else None


async def install_queue_schema(connection) -> None:
    """Install the pinned queue and cache schema while startup holds its lock."""
    from pgqueuer import Queries

    raw = (await connection.get_raw_connection()).driver_connection
    queries = Queries.from_asyncpg_connection(raw, settings=_queue_settings())
    if not await queries.schema_is_installed():
        await queries.install(create_schema=True)
    await queries.verify_schema()
    await raw.execute(
        "CREATE TABLE IF NOT EXISTS opensoar_queue.os_cache "
        "(key text PRIMARY KEY, value text NOT NULL, expires_at timestamptz NOT NULL)"
    )
    await raw.execute(
        "CREATE INDEX IF NOT EXISTS ix_os_cache_expires_at "
        "ON opensoar_queue.os_cache (expires_at)"
    )


async def enqueue_sequence(
    session: AsyncSession, playbook_names: list[str], alert_id: uuid.UUID
) -> None:
    if settings.queue_backend == "celery":
        from opensoar.worker.tasks import execute_playbook_sequence_task

        execute_playbook_sequence_task.delay(playbook_names, str(alert_id))
        return

    from opensoar.worker.routing import highest_priority_queue

    await enqueue(
        session,
        JobEnvelope(
            version=1,
            kind="playbook_sequence",
            submission_id=uuid.uuid4(),
            alert_id=alert_id,
            playbook_names=playbook_names,
        ),
        priority=highest_priority_queue(playbook_names),
    )


async def enqueue_playbook(
    session: AsyncSession, playbook_name: str, alert_id: uuid.UUID | None = None
) -> str | None:
    if settings.queue_backend == "celery":
        from opensoar.worker.tasks import execute_playbook_task

        return execute_playbook_task.delay(playbook_name, str(alert_id) if alert_id else None).id

    from opensoar.worker.routing import queue_for_playbook

    return await enqueue(
        session,
        JobEnvelope(
            version=1,
            kind="playbook",
            submission_id=uuid.uuid4(),
            alert_id=alert_id,
            playbook_name=playbook_name,
        ),
        priority=queue_for_playbook(playbook_name),
    )


async def enqueue_triage(session: AsyncSession, request: TriageInput) -> uuid.UUID:
    submission_id = uuid.uuid4()
    if settings.queue_backend == "celery":
        from opensoar.worker.tasks import execute_playbook_task

        execute_playbook_task.delay(
            TRIAGE_QUEUE_NAME,
            submission_id=str(submission_id),
            triage_input=request.model_dump(mode="json", exclude_none=True),
            priority="low",
        )
    else:
        await enqueue(
            session,
            JobEnvelope(
                version=1,
                kind="playbook",
                submission_id=submission_id,
                playbook_name=TRIAGE_QUEUE_NAME,
                triage_input=request,
            ),
            priority="low",
        )
    return submission_id
