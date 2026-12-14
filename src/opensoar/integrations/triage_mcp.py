import asyncio

from pydantic import Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.config import settings
from opensoar.integrations.base import HealthCheckResult
from opensoar.models.integration import IntegrationInstance
from opensoar.triage.config import MAX_AGENT_TOOLS, McpServerConfig, McpTool, server_tools


class McpIntegrationConfig(McpServerConfig):
    server: str = Field(min_length=1, max_length=30)
    bearer_env: None = None


class TriageMcp:
    integration_type = "triage_mcp"

    def __init__(self, config: dict) -> None:
        try:
            data = McpIntegrationConfig.model_validate(config)
        except ValidationError:
            raise ValueError("Invalid MCP configuration. Check the sample config.") from None
        if not 1 <= len(data.tools) <= MAX_AGENT_TOOLS:
            raise ValueError("Configure between one and eight MCP tools per server")
        if data.url not in settings.triage_mcp_endpoints:
            raise ValueError("Approve this exact HTTPS URL in TRIAGE_MCP_ENDPOINTS")
        # Bind credentials to the approved URL so the UI cannot redirect a worker secret.
        self.tools = server_tools(data.server, data, settings.triage_mcp_endpoints[data.url])

    async def health_check(self) -> HealthCheckResult:
        from opensoar.triage.agent import TOOL_TIMEOUT, _mcp_adapter

        try:
            async with asyncio.timeout(TOOL_TIMEOUT):
                remote = await _mcp_adapter(self.tools[0]).list_tools()
            if {tool.name for tool in remote}.issuperset(tool.name for tool in self.tools):
                return HealthCheckResult(True, "All configured MCP tools are available")
            return HealthCheckResult(False, "MCP server did not list all configured tools")
        except Exception:  # noqa: BLE001 - Endpoint errors may contain private response data.
            return HealthCheckResult(False, "MCP connection failed. Check the endpoint and worker credential.")


async def load_mcp_tools(session: AsyncSession) -> tuple[McpTool, ...]:
    configs = (await session.scalars(
        select(IntegrationInstance.config).where(
            IntegrationInstance.integration_type == TriageMcp.integration_type,
            IntegrationInstance.enabled.is_(True),
            IntegrationInstance.tenant_id.is_(None),
            IntegrationInstance.partner.is_(None),
        ).limit(MAX_AGENT_TOOLS + 1)
    )).all()
    servers = [TriageMcp(config).tools for config in configs]
    if len({tools[0].server for tools in servers}) != len(servers):
        raise ValueError("Enabled MCP integrations must have distinct server names")
    tools = tuple(tool for server in servers for tool in server)
    if len(tools) > MAX_AGENT_TOOLS or len({tool.model_name for tool in tools}) != len(tools):
        raise ValueError("Enable up to eight tools from saved MCP servers, with distinct names")
    return tools
