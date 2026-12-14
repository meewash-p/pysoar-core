import asyncio
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import select, text

from opensoar.config import settings
from opensoar.models.action_result import ActionResult
from opensoar.models.activity import Activity
from opensoar.models.incident import Incident
from opensoar.models.observable import Observable
from opensoar.models.playbook_run import PlaybookRun
from opensoar.worker.queue import run_id_for


@pytest.fixture
def triage_catalog(tmp_path, monkeypatch):
    root = tmp_path / "triage"
    agents = root / "agents"
    agents.mkdir(parents=True)
    (agents / "soc.md").write_text(
        "---\ndescription: Check incident evidence\nmodel: openai:test-model\n---\n"
        "Investigate the incident.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "triage_agent_dir", str(root), raising=False)
    monkeypatch.setattr(settings, "openai_api_key", "test-key")
    return root


@pytest.fixture
async def triage_incident(session):
    incident = Incident(title="Triage API test", severity="medium")
    session.add(incident)
    await session.commit()
    return incident


async def test_triage_submits_only_trusted_incident_context(
    client, registered_analyst, triage_incident, triage_catalog
):
    headers = registered_analyst["headers"]
    path = f"/api/v1/incidents/{triage_incident.id}/triage"
    listing = await client.get(f"{path}/agents", headers=headers)
    assert listing.json() == {
        "agents": [{"id": "soc", "description": "Check incident evidence"}],
        "default_agent": "soc",
    }

    with patch("opensoar.worker.tasks.execute_playbook_task.delay") as delay:
        rejected = await client.post(path, headers=headers, json={"incident_id": str(uuid.uuid4())})
        assert rejected.status_code == 422
        delay.assert_not_called()
        response = await client.post(path, headers=headers, json={})

    assert response.status_code == 202
    result = response.json()
    assert result["run_id"] == str(run_id_for(uuid.UUID(result["submission_id"])))
    assert delay.call_args.kwargs["triage_input"] == {
        "incident_id": str(triage_incident.id),
        "requester_id": registered_analyst["analyst"]["id"],
        "agent_id": "soc",
    }


async def test_ui_provider_enables_builtin_triage(
    client, registered_admin, triage_incident, monkeypatch
):
    monkeypatch.setattr(settings, "triage_agent_dir", None)
    monkeypatch.setattr(settings, "triage_default_agent", None)
    monkeypatch.setattr(settings, "openai_api_key", None)
    headers = registered_admin["headers"]
    response = await client.post("/api/v1/ai/settings/connections", headers=headers, json={
        "name": "Gemini", "integration_type": "ai_triage_provider",
        "config": {
            "api_key": "test-provider-token",
            "models": ["google-ai-studio/gemini-2.5-flash", "google-ai-studio/gemini-2.5-pro"],
            "account_id": "a" * 32,
        },
    })
    assert response.status_code == 201
    assert "test-provider-token" not in response.text

    path = f"/api/v1/incidents/{triage_incident.id}/triage"
    listing = await client.get(f"{path}/agents", headers=headers)
    assert listing.json()["default_agent"] == "soc-triage"
    assert listing.json()["models"] == [
        "google-ai-studio/gemini-2.5-flash", "google-ai-studio/gemini-2.5-pro",
    ]
    with patch(
        "opensoar.api.incident_triage.enqueue_triage", return_value=uuid.uuid4()
    ) as enqueue:
        rejected = await client.post(path, headers=headers, json={"model": "unconfigured-model"})
        assert rejected.status_code == 422
        enqueue.assert_not_awaited()
        assert (await client.post(path, headers=headers, json={})).status_code == 202
        selected = await client.post(
            path, headers=headers, json={"model": "google-ai-studio/gemini-2.5-pro"},
        )
        assert selected.status_code == 202
        assert enqueue.await_args.args[1].model == "google-ai-studio/gemini-2.5-pro"

    response = await client.patch(
        f"/api/v1/ai/settings/connections/{response.json()['id']}",
        headers=headers, json={"enabled": False},
    )
    assert response.status_code == 200
    assert (await client.get(f"{path}/agents", headers=headers)).json()["agents"] == []


async def test_triage_with_tenant_validator_stops_before_enqueue(
    client, registered_analyst, triage_incident, triage_catalog, monkeypatch
):
    from opensoar.main import app

    monkeypatch.setattr(app.state, "tenant_access_validators", [object()])
    path = f"/api/v1/incidents/{triage_incident.id}/triage"
    headers = registered_analyst["headers"]
    with patch("opensoar.worker.tasks.execute_playbook_task.delay") as delay:
        response = await client.post(path, headers=headers, json={})
    assert response.status_code == 403
    delay.assert_not_called()


@pytest.mark.parametrize("backend", ["postgres", "celery"])
async def test_triage_run_executes_and_is_safe_to_redeliver(
    backend, client, session, registered_analyst, triage_incident, triage_catalog, monkeypatch
):
    from opensoar.triage import agent
    from opensoar.worker.postgres import _handle, prepare_database
    from opensoar.worker.queue import JobEnvelope
    from opensoar.worker.tasks import execute_playbook_task

    monkeypatch.setattr(settings, "queue_backend", backend)
    monkeypatch.setattr(settings, "playbook_dirs", "")
    monkeypatch.setattr("opensoar.core.decorators._PLAYBOOK_REGISTRY", {})
    session.add(Observable(incident_id=triage_incident.id, type="ip", value="192.0.2.1"))
    await session.commit()
    async def record_then_report(*args, trace, **kwargs):
        with trace.step("Model call: test-model"):
            pass
        return agent.AgentReport(
            assessment=agent.TriageAssessment(
                summary="Correlated events support escalation.",
                severity="high",
                evidence_refs=["observable-1"],
                gaps=[],
                next_steps=[],
            ),
            sources={"observable-1": "Observable"},
            incomplete=False,
        )

    investigate = AsyncMock(side_effect=record_then_report)
    monkeypatch.setattr(agent, "investigate", investigate)
    if backend == "postgres":
        await prepare_database()
    with patch.object(execute_playbook_task, "delay") as delay:
        response = await client.post(
            f"/api/v1/incidents/{triage_incident.id}/triage",
            headers=registered_analyst["headers"],
            json={},
        )
    assert response.status_code == 202
    body = response.json()

    if backend == "postgres":
        row = (
            await session.execute(
                text(
                    "SELECT id, payload FROM opensoar_queue.os_pgqueuer WHERE "
                    "(convert_from(payload, 'UTF8')::jsonb ->> 'submission_id') = :id"
                ),
                {"id": body["submission_id"]},
            )
        ).one()
        try:
            envelope = JobEnvelope.model_validate_json(row.payload)
            await _handle(envelope, attempts=0)
            await _handle(envelope, attempts=1)
        finally:
            await session.execute(
                text("DELETE FROM opensoar_queue.os_pgqueuer WHERE id = :id"), {"id": row.id}
            )
            await session.commit()
    else:
        args, kwargs = delay.call_args
        kwargs.pop("priority")
        for _ in range(2):
            await asyncio.to_thread(execute_playbook_task.run, *args, **kwargs)

    investigate.assert_awaited_once()
    run = await session.get(PlaybookRun, uuid.UUID(body["run_id"]))
    assert run.status == "success"
    steps = await session.scalars(
        select(ActionResult.action_name).where(ActionResult.run_id == run.id)
    )
    assert set(steps) == {"Model call: test-model", "Investigate incident"}
    await session.refresh(triage_incident)
    assert triage_incident.severity == "high"
    actions = (
        await session.scalars(
            select(Activity.action).where(Activity.incident_id == triage_incident.id)
        )
    ).all()
    assert sorted(actions) == ["comment", "severity_change"]


async def test_custom_agent_triage_remains_an_ordinary_playbook(
    client, session, registered_analyst, monkeypatch
):
    from opensoar.core.decorators import playbook
    from opensoar.models.playbook import PlaybookDefinition
    from opensoar.worker.tasks import _execute

    monkeypatch.setattr(settings, "triage_agent_dir", "")
    monkeypatch.setattr(settings, "playbook_dirs", "")
    monkeypatch.setattr("opensoar.core.decorators._PLAYBOOK_REGISTRY", {})

    @playbook(name="agent_triage", trigger="manual")
    async def custom(_):
        return {"custom": True}

    result = await _execute("agent_triage", None)
    assert result["status"] == "success"
    definition = await session.scalar(
        select(PlaybookDefinition).where(PlaybookDefinition.name == "agent_triage")
    )
    with patch("opensoar.worker.tasks.execute_playbook_task.delay") as delay:
        response = await client.post(
            f"/api/v1/playbooks/{definition.id}/run", headers=registered_analyst["headers"], json={}
        )
    assert response.status_code == 200
    delay.assert_called_once_with("agent_triage", None)
