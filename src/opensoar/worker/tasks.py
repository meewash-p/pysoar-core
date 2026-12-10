from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from celery import Task

from opensoar.triage.contracts import TRIAGE_PLAYBOOK_NAME, TriageInput
from opensoar.worker.celery_app import celery_app
from opensoar.worker.routing import (
    QUEUE_DEFAULT,
    highest_priority_queue,
    queue_for_playbook,
    queue_for_priority,
)

logger = logging.getLogger(__name__)


class _PlaybookRoutedTask(Task):
    """Celery Task that picks its queue from the playbook's priority.

    The playbook name is always the first positional arg (either a string for
    ``execute_playbook`` or a list[str] for ``execute_playbook_sequence``).
    Callers may override the chosen queue with ``priority="high"`` etc on
    ``delay()``. The override is stripped before the task runs — workers
    never see it.
    """

    abstract = True

    def _resolve_queue(self, args: tuple, priority_override: str | None) -> str:
        if priority_override is not None:
            return queue_for_priority(priority_override)
        if not args:
            return QUEUE_DEFAULT
        first = args[0]
        if isinstance(first, str):
            return queue_for_playbook(first)
        if isinstance(first, list):
            return highest_priority_queue([n for n in first if isinstance(n, str)])
        return QUEUE_DEFAULT

    def delay(self, *args, **kwargs):
        priority = kwargs.pop("priority", None)
        queue = self._resolve_queue(args, priority)
        return self.apply_async(args=args, kwargs=kwargs, queue=queue)


def _run_async(coro):
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, coro).result()
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)


@asynccontextmanager
async def _submission_lock(connection, submission_id: uuid.UUID):
    from sqlalchemy import text
    from sqlalchemy.exc import SQLAlchemyError

    key = int.from_bytes(submission_id.bytes[:8], "big", signed=True)
    await connection.execute(text("SELECT pg_advisory_lock(:key)"), {"key": key})
    await connection.commit()
    try:
        yield
    finally:
        try:
            await connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})
            await connection.commit()
        except SQLAlchemyError:
            logger.warning("Could not release playbook submission lock %s", submission_id)


@asynccontextmanager
async def _playbook_session(session_factory=None, *, submission_id: uuid.UUID | None = None):
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from opensoar.config import settings

    if session_factory is not None:
        if submission_id is not None:
            raise ValueError("Durable playbooks require a dedicated database connection")
        async with session_factory() as session:
            yield session
        return

    engine = create_async_engine(settings.database_url)
    try:
        if submission_id is None:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                yield session
        else:
            async with (
                engine.connect() as connection,
                _submission_lock(connection, submission_id),
                AsyncSession(connection, expire_on_commit=False) as session,
            ):
                yield session
    finally:
        await engine.dispose()


async def _run_playbook(
    executor,
    playbook,
    alert_id: uuid.UUID | None,
    submission_id: uuid.UUID | None,
    *,
    sequence_id: uuid.UUID | None = None,
    position: int | None = None,
    total: int | None = None,
    manual_input: dict | None = None,
):
    from opensoar.core.executor import INTERRUPTED_RUN_ERROR
    from opensoar.models.playbook_run import PlaybookRun
    from opensoar.worker.queue import run_id_for

    run_id = None
    if submission_id is not None:
        run_id = run_id_for(submission_id, position or 1)
        previous = await executor.session.get(PlaybookRun, run_id)
        if previous is not None:
            if previous.status == "running":
                previous.status = "interrupted"
                previous.error = INTERRUPTED_RUN_ERROR
                previous.finished_at = datetime.now(UTC)
                await executor.session.commit()
            return previous

    return await executor.execute(
        playbook,
        alert_id=alert_id,
        manual_input=manual_input,
        sequence_id=sequence_id,
        sequence_position=position,
        sequence_total=total,
        run_id=run_id,
        celery_task_id=str(submission_id) if submission_id else None,
    )


async def _execute(
    playbook_name: str,
    alert_id: str | None,
    *,
    submission_id: uuid.UUID | None = None,
    triage_input: TriageInput | None = None,
) -> dict:
    from opensoar.config import settings
    from opensoar.core.executor import PlaybookExecutor
    from opensoar.core.registry import PlaybookRegistry

    registry = PlaybookRegistry(settings.playbook_directories)
    playbooks = registry.discover()
    if playbook_name == TRIAGE_PLAYBOOK_NAME:
        if triage_input is None or submission_id is None or alert_id is not None:
            raise ValueError("Start AI triage from an incident")
        from opensoar.triage.playbook import register

        register()
    elif triage_input is not None:
        raise ValueError("Unexpected incident triage input")
    playbook = playbooks.get(playbook_name)
    if playbook is None:
        raise ValueError(f"Playbook '{playbook_name}' not found in registry")

    async with _playbook_session(submission_id=submission_id) as session:
        await registry.sync_to_db(session)
        run = await _run_playbook(
            PlaybookExecutor(session),
            playbook,
            uuid.UUID(alert_id) if alert_id else None,
            submission_id,
            manual_input=triage_input.model_dump() if triage_input is not None else None,
        )
        return {"run_id": str(run.id), "status": run.status, "error": run.error}


async def _execute_sequence(
    playbook_names: list[str],
    alert_id: str | None,
    *,
    session_factory: Callable | None = None,
    submission_id: uuid.UUID | None = None,
) -> dict:
    from opensoar.config import settings
    from opensoar.core.executor import PlaybookExecutor
    from opensoar.core.registry import PlaybookRegistry

    registry = PlaybookRegistry(settings.playbook_directories)
    playbooks = registry.discover()
    sequence_id = submission_id or uuid.uuid4()
    alert_uuid = uuid.UUID(alert_id) if alert_id else None

    results = []
    async with _playbook_session(session_factory, submission_id=submission_id) as session:
        await registry.sync_to_db(session)
        executor = PlaybookExecutor(session)

        for position, name in enumerate(playbook_names, start=1):
            playbook = playbooks.get(name)
            if playbook is None:
                raise ValueError(f"Playbook '{name}' not found in registry")
            run = await _run_playbook(
                executor,
                playbook,
                alert_uuid,
                submission_id,
                sequence_id=sequence_id,
                position=position,
                total=len(playbook_names),
            )
            results.append(
                {
                    "playbook_name": name,
                    "run_id": str(run.id),
                    "sequence_id": str(sequence_id),
                    "sequence_position": position,
                    "sequence_total": len(playbook_names),
                    "status": run.status,
                    "error": run.error,
                }
            )
            if run.status == "interrupted":
                break
    return {"alert_id": alert_id, "results": results}


@celery_app.task(
    name="opensoar.execute_playbook",
    bind=True,
    max_retries=3,
    base=_PlaybookRoutedTask,
)
def execute_playbook_task(
    self,
    playbook_name: str,
    alert_id: str | None = None,
    *,
    submission_id: str | None = None,
    triage_input: dict | None = None,
) -> dict:
    logger.info(f"Executing playbook '{playbook_name}' (alert_id={alert_id})")

    try:
        if triage_input is not None:
            result = _run_async(_execute(
                playbook_name,
                alert_id,
                submission_id=uuid.UUID(submission_id) if submission_id else None,
                triage_input=TriageInput.model_validate(triage_input),
            ))
        else:
            result = _run_async(_execute(playbook_name, alert_id))
        logger.info(f"Playbook '{playbook_name}' finished: {result}")
        return result
    # Celery task retry path — playbooks execute arbitrary user code so any
    # subclass of ``Exception`` is a legitimate retry trigger. ``BaseException``
    # (SystemExit, KeyboardInterrupt) still propagates to shut the worker down.
    except Exception as e:  # noqa: BLE001 - retry path for arbitrary user code
        logger.exception(f"Playbook '{playbook_name}' failed")
        raise self.retry(exc=e, countdown=2**self.request.retries)


@celery_app.task(
    name="opensoar.execute_playbook_sequence",
    bind=True,
    max_retries=3,
    base=_PlaybookRoutedTask,
)
def execute_playbook_sequence_task(self, playbook_names: list[str], alert_id: str | None = None) -> dict:
    logger.info(f"Executing playbook sequence {playbook_names} (alert_id={alert_id})")

    try:
        result = _run_async(_execute_sequence(playbook_names, alert_id))
        logger.info(f"Playbook sequence finished: {result}")
        return result
    # Celery task retry path — sequences run arbitrary user code. See the
    # single-playbook task above for the same rationale.
    except Exception as e:  # noqa: BLE001 - retry path for arbitrary user code
        logger.exception("Playbook sequence failed")
        raise self.retry(exc=e, countdown=2**self.request.retries)
