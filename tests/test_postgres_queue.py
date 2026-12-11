from __future__ import annotations

import asyncio
import subprocess
import sys
import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError
from sqlalchemy import select, text

from opensoar.config import Settings, settings
from opensoar.core.decorators import playbook
from opensoar.models.playbook_run import PlaybookRun
from opensoar.worker.queue import JobEnvelope, entrypoint_for, run_id_for


def test_job_envelope_keeps_order_and_submission_identity():
    submission_id = uuid.uuid4()
    envelope = JobEnvelope(
        version=1,
        kind="playbook_sequence",
        submission_id=submission_id,
        playbook_names=["first", "second"],
        alert_id=uuid.uuid4(),
    )

    decoded = JobEnvelope.model_validate_json(envelope.model_dump_json())
    assert decoded == envelope
    assert decoded.playbook_names == ["first", "second"]


def test_job_envelope_rejects_unknown_versions():
    with pytest.raises(ValidationError):
        JobEnvelope(
            version=2,
            kind="playbook",
            submission_id=uuid.uuid4(),
            playbook_name="example",
        )


def test_queue_lanes_and_run_ids_are_stable():
    submission_id = uuid.uuid4()

    assert entrypoint_for("high") == entrypoint_for("default")
    assert entrypoint_for("low") != entrypoint_for("default")
    assert run_id_for(submission_id, 1) == run_id_for(submission_id, 1)
    assert run_id_for(submission_id, 1) != run_id_for(submission_id, 2)


def test_queue_backend_keeps_legacy_default_and_accepts_postgres(monkeypatch):
    monkeypatch.delenv("OPENSOAR_QUEUE_BACKEND", raising=False)
    monkeypatch.delenv("QUEUE_BACKEND", raising=False)
    monkeypatch.delenv("RETENTION_SCHEDULE_ENABLED", raising=False)
    base = {"_env_file": None, "jwt_secret": "jwt", "api_key_secret": "key"}
    assert Settings(**base).queue_backend == "celery"
    postgres = Settings(**base, OPENSOAR_QUEUE_BACKEND="postgres")
    assert postgres.queue_backend == "postgres"
    assert not postgres.retention_schedule_enabled


def test_startup_uses_deployment_migration_config(tmp_path, monkeypatch):
    from alembic import command

    from opensoar.worker.postgres import _upgrade

    monkeypatch.chdir(tmp_path)
    (tmp_path / "alembic.ini").write_text("[alembic]\nscript_location = %(here)s/migrations\n")
    upgrade = MagicMock()
    monkeypatch.setattr(command, "upgrade", upgrade)

    _upgrade(object())

    config = upgrade.call_args.args[0]
    assert config.get_main_option("script_location") == str(tmp_path / "migrations")


async def test_worker_failure_exits_without_waiting_for_signal(monkeypatch):
    from pgqueuer import PgQueuer

    from opensoar.worker import postgres

    engine = MagicMock()
    connection = engine.connect.return_value.__aenter__.return_value
    connection.get_raw_connection = AsyncMock()
    engine.dispose = AsyncMock()
    monkeypatch.setattr(postgres, "create_async_engine", lambda *args, **kwargs: engine)
    worker = MagicMock()
    worker.run = AsyncMock(side_effect=RuntimeError("queue connection lost"))
    monkeypatch.setattr(PgQueuer, "from_asyncpg_connection", lambda *args, **kwargs: worker)

    with pytest.raises(RuntimeError, match="queue connection lost"):
        await asyncio.wait_for(postgres._run_lane(postgres.BACKGROUND_ENTRYPOINT, 2, asyncio.Event()), 1)


def test_combined_runner_drains_worker_on_sigterm():
    result = subprocess.run(
        [sys.executable, "-c", """
import asyncio
import os
import signal

import uvicorn

from opensoar import runner
from opensoar.worker import postgres

async def prepare():
    pass

async def worker(stop):
    await stop.wait()
    print("worker drained")

async def serve(self, sockets=None):
    os.kill(os.getpid(), signal.SIGTERM)
    while not self.should_exit:
        await asyncio.sleep(0.01)

postgres.prepare_database = prepare
postgres.run_workers = worker
uvicorn.Server._serve = serve
asyncio.run(runner._run("all"))
"""],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "worker drained" in result.stdout


@pytest.mark.asyncio
async def test_postgres_enqueue_obeys_callers_transaction(session, db_session_factory, monkeypatch):
    from opensoar.worker.postgres import prepare_database
    from opensoar.worker.queue import enqueue

    await prepare_database()
    monkeypatch.setattr(settings, "queue_backend", "postgres")
    envelope = JobEnvelope(
        version=1,
        kind="playbook",
        submission_id=uuid.uuid4(),
        playbook_name="queue-transaction-probe",
    )

    dedupe_key = f"queue-probe:{uuid.uuid4()}"
    payload = envelope.model_dump_json(exclude={"triage_input"}).encode()
    assert await enqueue(session, envelope, dedupe_key=dedupe_key) == str(envelope.submission_id)
    duplicate = JobEnvelope(
        version=1,
        kind="playbook",
        submission_id=uuid.uuid4(),
        playbook_name="duplicate-queue-transaction-probe",
    )
    assert await enqueue(session, duplicate, dedupe_key=dedupe_key) is None
    await session.rollback()
    async with db_session_factory() as verify:
        count = await verify.scalar(
            text(
                "SELECT count(*) FROM opensoar_queue.os_pgqueuer "
                "WHERE payload = :payload"
            ),
            {"payload": payload},
        )
        assert count == 0

    assert await enqueue(session, envelope) == str(envelope.submission_id)
    await session.commit()
    try:
        async with db_session_factory() as verify:
            count = await verify.scalar(
                text(
                    "SELECT count(*) FROM opensoar_queue.os_pgqueuer "
                    "WHERE payload = :payload"
                ),
                {"payload": payload},
            )
            assert count == 1
    finally:
        await session.execute(
            text("DELETE FROM opensoar_queue.os_pgqueuer WHERE payload = :payload"),
            {"payload": payload},
        )
        await session.commit()


@pytest.mark.asyncio
async def test_postgres_cache_is_shared_and_prefix_invalidation_is_literal(session, monkeypatch):
    from opensoar.integrations.cache import EnrichmentCache, PostgresCacheBackend
    from opensoar.worker.postgres import prepare_database

    await prepare_database()
    monkeypatch.setattr(settings, "queue_backend", "postgres")
    cache = EnrichmentCache(PostgresCacheBackend())
    value = "198.51.100.4"
    await cache.set("probe_under_score", "ip", value, {"ok": True}, 60)
    request_cache = EnrichmentCache(PostgresCacheBackend(session))
    global_session = MagicMock()
    global_session.begin.side_effect = AssertionError("cache checked out a new connection")
    with monkeypatch.context() as patch:
        patch.setattr("opensoar.db.async_session", global_session)
        assert await request_cache.get("probe_under_score", "ip", value) == {"ok": True}
    assert await cache.invalidate_source("probe_under_score") == 1
    assert await cache.get("probe_under_score", "ip", value) is None


_resume_calls: list[str] = []


@playbook(trigger="webhook", name="postgres_resume_first")
async def _resume_first(_alert):
    _resume_calls.append("first")
    return {"done": True}


@playbook(trigger="webhook", name="postgres_resume_failed")
async def _resume_failed(_alert):
    _resume_calls.append("failed")
    raise ValueError("recorded playbook failure")


@playbook(trigger="webhook", name="postgres_resume_ambiguous")
async def _resume_ambiguous(_alert):
    _resume_calls.append("ambiguous-side-effect")
    raise asyncio.CancelledError


@pytest.mark.asyncio
async def test_durable_sequence_skips_terminal_steps_and_flags_ambiguous_step(
    session, monkeypatch
):
    from opensoar.worker.postgres import prepare_database
    from opensoar.worker.tasks import _execute_sequence

    await prepare_database()
    monkeypatch.setattr(settings, "queue_backend", "postgres")
    playbook(trigger="webhook", name="postgres_resume_first")(_resume_first)
    playbook(trigger="webhook", name="postgres_resume_failed")(_resume_failed)
    playbook(trigger="webhook", name="postgres_resume_ambiguous")(_resume_ambiguous)
    _resume_calls.clear()
    submission_id = uuid.uuid4()
    names = ["postgres_resume_first", "postgres_resume_failed", "postgres_resume_ambiguous"]

    with pytest.raises(asyncio.CancelledError):
        await _execute_sequence(names, None, submission_id=submission_id)

    runs = (
        await session.execute(
            select(PlaybookRun)
            .where(PlaybookRun.sequence_id == submission_id)
            .order_by(PlaybookRun.sequence_position)
        )
    ).scalars().all()
    assert [run.status for run in runs] == ["success", "failed", "interrupted"]
    assert {run.celery_task_id for run in runs} == {str(submission_id)}

    result = await _execute_sequence(names, None, submission_id=submission_id)
    assert [item["status"] for item in result["results"]] == [
        "success",
        "failed",
        "interrupted",
    ]
    assert _resume_calls == ["first", "failed", "ambiguous-side-effect"]
