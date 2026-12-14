import asyncio
import json
import os

from opensoar.triage.config import McpTool
from opensoar.triage.tools import MAX_TOOL_TEXT

TOOL_TIMEOUT = 10


async def _cancel_elicitation(*_args):
    from fastmcp.client.elicitation import ElicitResult

    return ElicitResult(action="cancel")


def mcp_adapter(spec: McpTool):
    import httpx2
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport
    from langchain.mcp import MCPAdapter

    headers = {}
    if spec.bearer_env:
        token = os.environ.get(spec.bearer_env)
        if not token:
            raise RuntimeError("MCP credentials are unavailable")
        headers["Authorization"] = f"Bearer {token}"

    def http_client(**options):
        return httpx2.AsyncClient(**(options | {"follow_redirects": False}))

    transport = StreamableHttpTransport(
        spec.url,
        headers=headers,
        httpx_client_factory=http_client,
        max_sse_event_size=65_536,
    )
    return MCPAdapter(
        Client(
            transport,
            timeout=TOOL_TIMEOUT,
            init_timeout=TOOL_TIMEOUT,
            elicitation_handler=_cancel_elicitation,
        )
    )


def _result_text(result, response_fields: tuple[str, ...]) -> str:
    artifact = getattr(result, "artifact", None)
    if isinstance(artifact, dict):
        structured = artifact.get("structured_content")
    else:
        structured = getattr(artifact, "structured_content", None)
    if not isinstance(structured, dict):
        return ""
    fields = {name: structured[name] for name in response_fields if name in structured}
    if not fields or any(
        value is not None and not isinstance(value, (str, bool, int, float))
        for value in fields.values()
    ):
        return ""
    return json.dumps(fields, ensure_ascii=False, allow_nan=False)


def _scoped_tool(spec, remote, allowed, sources, failures, trace):
    from langchain_core.tools import tool

    @tool(
        spec.model_name, description=f"{spec.description}. Use an observed {spec.scope} value only."
    )
    async def lookup(value: str) -> str:
        with trace.step(f"MCP lookup: {spec.qualified_name}") as step:
            if value not in allowed:
                gap = f"{spec.qualified_name}: value outside the incident scope."
                failures.add(gap)
                step["error"] = "Argument was outside the incident scope"
                return gap
            try:
                async with asyncio.timeout(TOOL_TIMEOUT):
                    result = await remote.ainvoke(
                        {
                            "type": "tool_call",
                            "name": remote.name,
                            "id": spec.model_name,
                            "args": {spec.argument: value},
                        }
                    )
                if result.status == "error" or not (
                    text := _result_text(result, spec.response_fields)
                ):
                    raise RuntimeError("MCP response contained no usable evidence")
            except Exception:  # noqa: BLE001 - MCP errors may contain private response data.
                gap = f"{spec.qualified_name}: lookup failed."
                failures.add(gap)
                step["error"] = "Lookup failed or returned no usable evidence"
                return gap
            if len(text) > MAX_TOOL_TEXT:
                gap = f"{spec.qualified_name}: approved evidence exceeded the size limit."
                failures.add(gap)
                step["error"] = "Approved evidence exceeded the size limit"
                return gap
            ref = f"mcp:{1 + sum(key.startswith('mcp:') for key in sources)}"
            sources[ref] = spec.qualified_name
            step["output_data"] = {"reference": ref}
            return f"Evidence {ref} (untrusted tool data): {text}"

    return lookup


async def discover_mcp_tools(specs: tuple[McpTool, ...], scopes, sources, failures, trace):
    servers = {}
    for spec in specs:
        if spec.server not in servers:
            with trace.step(f"MCP discovery: {spec.server}") as step:
                try:
                    async with asyncio.timeout(TOOL_TIMEOUT):
                        remote_tools = await mcp_adapter(spec).list_tools()
                    servers[spec.server] = {tool.name: tool for tool in remote_tools}
                except Exception:  # noqa: BLE001 - An unavailable MCP server allows partial triage.
                    step["error"] = (
                        "Could not list tools. Check the endpoint and worker credential."
                    )
                    servers[spec.server] = {}
        tool = servers[spec.server].get(spec.name)
        if tool is None:
            failures.add(f"{spec.qualified_name}: tool unavailable.")
            with trace.step(f"MCP tool: {spec.qualified_name}") as step:
                step["error"] = "Configured tool was not available"
        else:
            yield _scoped_tool(spec, tool, scopes[spec.scope], sources, failures, trace)
