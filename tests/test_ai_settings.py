from unittest.mock import AsyncMock, patch
from uuid import uuid4

from opensoar.config import settings
from opensoar.integrations.ai_triage_provider import AiTriageProvider
from opensoar.models.incident import Incident
from opensoar.models.integration import IntegrationInstance


async def test_model_discovery_checks_destination_and_admin_access(
    client, registered_admin, registered_analyst, monkeypatch,
):
    endpoint = "https://gateway.example.test/v1"
    monkeypatch.setattr(settings, "ai_triage_provider_endpoints", [endpoint])
    discovery = AsyncMock(return_value=(["soc-model"], "endpoint"))
    monkeypatch.setattr(AiTriageProvider, "list_models", discovery)
    path = "/api/v1/ai/settings/connections/models"
    config = {"provider": "custom", "base_url": endpoint, "api_key": "test-key"}
    response = await client.post(path, headers=registered_analyst["headers"], json={"config": config})
    assert response.status_code == 403
    response = await client.post(
        path, headers=registered_admin["headers"],
        json={"config": {**config, "base_url": "http://127.0.0.1:1234/v1"}},
    )
    assert response.status_code == 422
    discovery.assert_not_awaited()
    response = await client.post(path, headers=registered_admin["headers"], json={"config": config})
    assert response.status_code == 200
    assert response.json() == {"models": ["soc-model"], "source": "endpoint"}
    discovery.assert_awaited_once()


async def test_ai_settings_hide_credentials_and_keep_existing_connections(
    client, session, registered_admin, registered_analyst
):
    row = IntegrationInstance(
        name="Existing provider", integration_type="ai_triage",
        config={"api_key": "existing-secret", "model": "legacy-model"},
    )
    session.add(row)
    await session.commit()
    headers = registered_admin["headers"]
    path = "/api/v1/ai/settings/connections"
    assert (await client.get(path, headers=registered_analyst["headers"])).status_code == 403
    assert (await client.get(f"/api/v1/integrations/{row.id}", headers=headers)).status_code == 404
    assert str(row.id) not in (await client.get("/api/v1/integrations", headers=headers)).text

    response = await client.get(f"{path}/{row.id}", headers=headers)
    assert response.json()["provider_config"]["models"] == ["legacy-model"]
    assert "existing-secret" not in response.text

    switched = await client.patch(f"{path}/{row.id}", headers=headers, json={
        "config": {"provider": "gemini", "models": ["new-model"]},
    })
    assert switched.status_code == 422

    response = await client.patch(f"{path}/{row.id}", headers=headers, json={
        "config": {"provider": "openai", "models": ["legacy-model", "new-model"],
                   "enabled_models": ["new-model"]},
    })
    assert response.status_code == 200
    await session.refresh(row)
    assert row.config["api_key"] == "existing-secret"
    await session.delete(row)
    await session.commit()


async def test_analysts_can_triage_closed_cases_with_severity_updates_disabled(
    client, session, registered_admin, registered_analyst, monkeypatch, tmp_path,
):
    monkeypatch.setattr(settings, "triage_agent_dir", str(tmp_path))
    monkeypatch.setattr(settings, "triage_default_agent", None)
    monkeypatch.setattr(settings, "openai_api_key", "test-key")
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents/soc.md").write_text(
        "---\ndescription: Check evidence\nmodel: openai:test-model\n---\nReview evidence.\n",
        encoding="utf-8",
    )
    incident = Incident(title="Policy test", severity="medium", status="closed")
    session.add(incident)
    await session.commit()
    settings_path = "/api/v1/ai/settings"
    run_path = f"/api/v1/incidents/{incident.id}/triage"
    admin = registered_admin["headers"]
    analyst = registered_analyst["headers"]

    dashboard = await client.get(settings_path, headers=admin)
    before = dashboard.json()["policy"]
    assert dashboard.json()["agents"][0]["id"] == "soc"
    assert dashboard.json()["provider_source"] == "environment"
    assert (
        await client.put(f"{settings_path}/policy", headers=analyst, json=before)
    ).status_code == 403
    try:
        response = await client.put(
            f"{settings_path}/policy", headers=admin, json={"severity_updates": False},
        )
        assert response.status_code == 200
        with patch("opensoar.api.incident_triage.enqueue_triage", return_value=uuid4()) as enqueue:
            assert (await client.post(run_path, headers=analyst, json={})).status_code == 202
            enqueue.assert_awaited_once()
    finally:
        await client.put(f"{settings_path}/policy", headers=admin, json=before)
