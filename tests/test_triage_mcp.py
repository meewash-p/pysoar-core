from unittest.mock import AsyncMock

from opensoar.config import settings
from opensoar.integrations.triage_mcp import load_mcp_tools
from opensoar.integrations.triage_provider import TriageProvider
from opensoar.triage.config import load_catalog


async def test_gui_mcp_tools_use_only_approved_endpoints(
    client, session, registered_admin, monkeypatch
):
    endpoint = "https://inventory.example.net/mcp"
    monkeypatch.setattr(settings, "triage_mcp_endpoints", {endpoint: "TRIAGE_INVENTORY_TOKEN"})
    monkeypatch.setattr(settings, "triage_agent_dir", None)
    headers = registered_admin["headers"]
    config = {
        "server": "inventory",
        "url": endpoint,
        "tools": {
            "lookup_host": {
                "argument": "hostname", "scope": "asset", "description": "Read inventory",
                "response_fields": ["role"],
            }
        },
    }

    async def create(config):
        return await client.post("/api/v1/ai/settings/connections", headers=headers, json={
            "name": "Inventory", "integration_type": "triage_mcp", "config": config,
        })

    assert (await create(config | {"url": "https://other.example.net/mcp"})).status_code == 422
    assert (await create(config | {"bearer_env": "TRIAGE_OTHER_TOKEN"})).status_code == 422
    response = await create(config)
    assert response.status_code == 201
    assert response.json()["mcp_config"] == config
    assert "TRIAGE_INVENTORY_TOKEN" not in response.text

    provider = TriageProvider({"model": "test-model", "api_key": "test-key"})
    monkeypatch.setattr("opensoar.triage.config.load_triage_provider", AsyncMock(return_value=provider))
    tools = (await load_catalog(session)).profiles["soc-triage"].tools
    assert [tool.qualified_name for tool in tools] == ["inventory.lookup_host"]
    assert tools[0].bearer_env == "TRIAGE_INVENTORY_TOKEN"

    monkeypatch.setattr(settings, "triage_mcp_endpoints", {})
    response = await client.patch(
        f"/api/v1/ai/settings/connections/{response.json()['id']}",
        headers=headers, json={"enabled": False},
    )
    assert response.status_code == 200
    assert not await load_mcp_tools(session)
