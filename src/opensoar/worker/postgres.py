from __future__ import annotations

import asyncio
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from opensoar.config import settings
from opensoar.worker.queue import (
    BACKGROUND_ENTRYPOINT,
    HOT_ENTRYPOINT,
    QUEUE_SETTINGS,
    JobEnvelope,
    install_queue_schema,
)

STARTUP_LOCK = 781230151


def _upgrade(sync_connection) -> None:
    from alembic import command
    from alembic.config import Config

    config = Config("alembic.ini")
    config.attributes["connection"] = sync_connection
    config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
    command.upgrade(config, "head")


async def prepare_database() -> None:
    """Apply core migrations and install queue tables once across all replicas."""
    from sqlalchemy import text

    engine = create_async_engine(settings.database_url)
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT pg_advisory_lock(:key)"), {"key": STARTUP_LOCK})
            await connection.commit()
            try:
                await connection.run_sync(_upgrade)
                await connection.commit()
                await install_queue_schema(connection)
                await connection.commit()
            finally:
                await connection.execute(
                    text("SELECT pg_advisory_unlock(:key)"), {"key": STARTUP_LOCK}
                )
                await connection.commit()
    finally:
        await engine.dispose()


async def _run_enrichment(envelope: JobEnvelope) -> None:
    from opensoar.worker.enrichment import _run_enrichment

    engine = create_async_engine(settings.database_url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        await _run_enrichment(
            session_factory=factory,
            observable_id=str(envelope.observable_id),
            obs_type=envelope.observable_type,
            obs_value=envelope.observable_value,
            partner=envelope.partner,
        )
    finally:
        await engine.dispose()


async def _handle(envelope: JobEnvelope, attempts: int) -> None:
    try:
        if envelope.kind == "playbook_sequence":
            from opensoar.worker.tasks import _execute_sequence

            await _execute_sequence(
                envelope.playbook_names,
                str(envelope.alert_id) if envelope.alert_id else None,
                submission_id=envelope.submission_id,
            )
        elif envelope.kind == "playbook":
            from opensoar.worker.tasks import _execute

            await _execute(
                envelope.playbook_name,
                str(envelope.alert_id) if envelope.alert_id else None,
                submission_id=envelope.submission_id,
                triage_input=envelope.triage_input,
            )
        elif envelope.kind == "enrichment":
            await _run_enrichment(envelope)
    except Exception as exc:
        if attempts < 3:
            from pgqueuer import RetryRequested

            raise RetryRequested(
                delay=timedelta(seconds=2**attempts), reason=str(exc)
            ) from exc
        raise


async def _run_lane(entrypoint: str, concurrency: int, stop: asyncio.Event) -> None:
    from pgqueuer import Job, PgQueuer
    from pgqueuer.domain.settings import DBSettings

    from opensoar.integrations.cache import PostgresCacheBackend

    engine = create_async_engine(settings.database_url, pool_size=1, max_overflow=0)
    try:
        async with engine.connect() as connection:
            raw = (await connection.get_raw_connection()).driver_connection
            worker = PgQueuer.from_asyncpg_connection(
                raw, settings=DBSettings(**QUEUE_SETTINGS)
            )

            @worker.entrypoint(entrypoint, on_failure="hold")
            async def handle(job: Job) -> None:
                await _handle(job.payload_as(JobEnvelope), job.attempts)

            if entrypoint == HOT_ENTRYPOINT:
                if settings.retention_schedule_enabled:
                    @worker.schedule("opensoar.retention", "15 3 * * *")
                    async def purge(_schedule) -> None:
                        from opensoar.worker.retention import _execute_purge

                        await _execute_purge(False)

                @worker.schedule("opensoar.anomalies", "*/15 * * * *")
                async def anomalies(_schedule) -> None:
                    from opensoar.worker.anomaly import _run

                    await _run()

                @worker.schedule("opensoar.cache_cleanup", "*/15 * * * *")
                async def cleanup_cache(_schedule) -> None:
                    await PostgresCacheBackend().cleanup_expired()

            run = asyncio.create_task(
                worker.run(
                    batch_size=concurrency,
                    max_concurrent_tasks=concurrency,
                    shutdown_on_listener_failure=True,
                )
            )
            stopping = asyncio.create_task(stop.wait())
            try:
                await asyncio.wait((run, stopping), return_when=asyncio.FIRST_COMPLETED)
                if stop.is_set() and not run.done():
                    worker.shutdown.set()
                    await asyncio.wait((run,), timeout=25)
                if run.done():
                    await run
                if not stop.is_set():
                    raise RuntimeError(f"PostgreSQL consumer stopped: {entrypoint}")
            finally:
                stopping.cancel()
                if not run.done():
                    run.cancel()
                await asyncio.gather(run, stopping, return_exceptions=True)
    finally:
        await engine.dispose()


async def run_workers(stop: asyncio.Event) -> None:
    async with asyncio.TaskGroup() as workers:
        workers.create_task(_run_lane(HOT_ENTRYPOINT, 4, stop))
        workers.create_task(_run_lane(BACKGROUND_ENTRYPOINT, 2, stop))
