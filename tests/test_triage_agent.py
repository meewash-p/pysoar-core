from __future__ import annotations

import json

import pytest
from pydantic import Field

from opensoar.triage import agent as triage_agent
from opensoar.triage.config import TriageConfigError, load_profiles


@pytest.fixture
def triage_root(tmp_path):
    root = tmp_path / "triage"
    (root / "agents").mkdir(parents=True)
    (root / "skills" / "phishing").mkdir(parents=True)
    (root / "skills" / "phishing" / "SKILL.md").write_text(
        "---\nname: phishing\ndescription: Check reported messages\n---\n"
        "Distinguish observations from inferences.\n",
        encoding="utf-8",
    )
    (root / "agents" / "soc.md").write_text(
        "---\ndescription: SOC triage\nmodel: openai:gpt-4o-mini\nskills: [phishing]\n"
        "---\nTriage the incident.\n",
        encoding="utf-8",
    )
    return root


def configure_mcp(root, *, url="https://inventory.example.test/mcp", argument="hostname"):
    profile = root / "agents" / "soc.md"
    profile.write_text(
        profile.read_text(encoding="utf-8").replace(
            "skills: [phishing]", "skills: [phishing]\ntools: [inventory.lookup_host]"
        ),
        encoding="utf-8",
    )
    (root / "mcp.toml").write_text(
        "[servers.inventory]\n"
        f'url = "{url}"\n'
        'bearer_env = "TRIAGE_INVENTORY_TOKEN"\n'
        "[servers.inventory.tools.lookup_host]\n"
        f'argument = "{argument}"\nscope = "asset"\n'
        'description = "Read the inventory entry for an observed host"\n'
        'response_fields = ["role"]\n',
        encoding="utf-8",
    )


def test_profile_resolves_named_skills_and_operator_selected_tools(triage_root):
    configure_mcp(triage_root)
    profile = load_profiles(triage_root)["soc"]
    assert profile.description == "SOC triage"
    assert profile.skills[0].instructions.startswith("Distinguish observations")
    assert profile.tools[0].qualified_name == "inventory.lookup_host"
    assert profile.tools[0].response_fields == ("role",)
    (triage_root / "skills" / "phishing" / "SKILL.md").write_text(
        "---\nname: phishing\ndescription: Check reported messages\n---\n"
        "Identify confirmed facts.\n",
        encoding="utf-8",
    )
    assert load_profiles(triage_root)["soc"].digest != profile.digest


def test_profile_supports_a_gateway_model_id(triage_root):
    profile = triage_root / "agents" / "soc.md"
    profile.write_text(profile.read_text().replace("gpt-4o-mini", "test-provider/model"))
    assert load_profiles(triage_root)["soc"].model == "openai:test-provider/model"


def test_agent_tool_list_defaults_to_all_and_can_deny_skill_tools(triage_root):
    configure_mcp(triage_root)
    agent = triage_root / "agents" / "soc.md"
    agent.write_text(agent.read_text().replace("tools: [inventory.lookup_host]\n", ""))
    skill = triage_root / "skills" / "phishing" / "SKILL.md"
    skill.write_text(skill.read_text().replace(
        "description: Check reported messages\n",
        "description: Check reported messages\ntools: [inventory.lookup_host]\n",
    ))
    assert [tool.qualified_name for tool in load_profiles(triage_root)["soc"].tools] == ["inventory.lookup_host"]
    agent.write_text(agent.read_text().replace("skills: [phishing]", "skills: [phishing]\ntools: []"))
    assert not load_profiles(triage_root)["soc"].tools
    agent.write_text(agent.read_text().replace("tools: []", "tools: [unknown.lookup]"))
    with pytest.raises(TriageConfigError, match="tool selection"):
        load_profiles(triage_root)


@pytest.mark.parametrize("url", ["http://mcp.local", "file:///tmp/script.py"])
def test_mcp_requires_credential_free_https(triage_root, url):
    configure_mcp(triage_root, url=url)
    with pytest.raises(TriageConfigError, match="MCP configuration"):
        load_profiles(triage_root)


def test_mcp_cannot_use_an_application_secret_variable(triage_root):
    configure_mcp(triage_root)
    mcp = triage_root / "mcp.toml"
    mcp.write_text(
        mcp.read_text(encoding="utf-8").replace("TRIAGE_INVENTORY_TOKEN", "JWT_SECRET"),
        encoding="utf-8",
    )
    with pytest.raises(TriageConfigError, match="MCP configuration"):
        load_profiles(triage_root)


def test_profile_cannot_load_skill_outside_root(triage_root, tmp_path):
    skill = triage_root / "skills" / "phishing" / "SKILL.md"
    outside = tmp_path / "external.md"
    outside.write_bytes(skill.read_bytes())
    skill.unlink()
    skill.symlink_to(outside)

    with pytest.raises(TriageConfigError, match="outside the configured directory"):
        load_profiles(triage_root)


def _script_model(monkeypatch, *tool_calls):
    pytest.importorskip("langchain.agents")
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage

    class ScriptedModel(GenericFakeChatModel):
        received: list = Field(default_factory=list)

        def bind_tools(self, tools, **kwargs):
            return self

        async def ainvoke(self, input, *args, **kwargs):
            self.received = input
            return await super().ainvoke(input, *args, **kwargs)

    model = ScriptedModel(
        messages=iter(
            AIMessage(
                content="",
                tool_calls=[{"name": name, "args": arguments, "id": f"call-{index}"}],
            )
            for index, (name, arguments) in enumerate(tool_calls)
        )
    )
    monkeypatch.setattr(triage_agent, "_chat_model", lambda *args, **kwargs: model)
    return model


def _assessment(refs):
    return (
        "TriageAssessment",
        {
            "summary": "Investigated the reported incident",
            "severity": "high",
            "evidence_refs": refs,
            "gaps": [],
            "next_steps": [],
        },
    )


async def test_langchain_agent_reads_evidence_then_returns_structured_assessment(
    triage_root, monkeypatch
):
    _script_model(monkeypatch, ("read_evidence", {"ref": "A1"}), _assessment(["A1"]))

    profile = load_profiles(triage_root)["soc"]
    trace = triage_agent.TriageTrace()
    report = await triage_agent.investigate(
        profile,
        {"incident": "Reported incident", "A1": "Observed correlated event"},
        indicators=frozenset(),
        assets=frozenset(),
        trace=trace,
    )
    assert not report.incomplete
    assert report.assessment.severity == "high"
    assert report.sources["A1"] == "A1"
    names = [step["action_name"] for step in trace.steps]
    assert names.count("Model call: gpt-4o-mini") == 2
    assert "Read incident evidence" in names
    assert "Observed correlated event" not in repr(trace.steps)


async def test_agent_rejects_unobserved_citations(triage_root, monkeypatch):
    _script_model(monkeypatch, _assessment(["A1"]))

    trace = triage_agent.TriageTrace()
    with pytest.raises(triage_agent.TriageAgentError, match="unobserved evidence"):
        await triage_agent.investigate(
            load_profiles(triage_root)["soc"],
            {"incident": "The incident", "A1": "Did not read this evidence"},
            indicators=frozenset(),
            assets=frozenset(),
            trace=trace,
        )
    assert trace.steps[-1]["status"] == "failed"
    assert "Did not read this evidence" not in repr(trace.steps)


async def test_agent_can_page_evidence_and_keep_temporary_notes(triage_root, monkeypatch):
    from langchain_core.messages import ToolMessage

    model = _script_model(
        monkeypatch,
        ("list_evidence", {"kind": "alert", "offset": 40}),
        ("read_evidence", {"ref": "alert-41"}),
        ("read_evidence", {"ref": "alert-41", "offset": 2000}),
        ("scratchpad", {"text": "Short analyst note"}),
        ("scratchpad", {}),
        _assessment(["alert-41"]),
    )
    trace = triage_agent.TriageTrace()
    evidence = {f"alert-{n}": "Linked alert" for n in range(1, 42)}
    evidence["alert-41"] = "x" * 2000 + "Evidence continuation"
    report = await triage_agent.investigate(
        load_profiles(triage_root)["soc"], evidence,
        indicators=frozenset(), assets=frozenset(), trace=trace,
    )
    outputs = [message.content for message in model.received if isinstance(message, ToolMessage)]
    assert any("alert-41" in output for output in outputs)
    assert any("Evidence continuation" in output for output in outputs)
    assert "Short analyst note" in outputs
    assert "Short analyst note" not in repr(trace.steps)
    assert report.sources["alert-41"] == "alert-41"
    assert not report.incomplete


async def test_mcp_sends_only_an_observed_value_and_attributes_tool_evidence(
    triage_root, monkeypatch
):
    pytest.importorskip("langchain.mcp")
    from fastmcp import Client, FastMCP
    from langchain.mcp import MCPAdapter
    from langchain_core.messages import ToolMessage

    configure_mcp(triage_root)
    calls = []
    role = "test laptop"
    server = FastMCP("inventory")

    @server.tool
    def lookup_host(hostname: str) -> dict:
        calls.append(hostname)
        return {"role": role, "private_field": "must stay on the MCP server"}

    @server.tool
    def not_allowed(hostname: str) -> dict:
        raise AssertionError("an unconfigured tool must never run")

    monkeypatch.setattr(
        triage_agent,
        "_mcp_adapter",
        lambda spec: MCPAdapter(
            Client(server, elicitation_handler=triage_agent._cancel_elicitation)
        ),
    )
    model = _script_model(
        monkeypatch,
        ("inventory__lookup_host", {"value": "host-a"}),
        _assessment(["mcp:1"]),
    )

    report = await triage_agent.investigate(
        load_profiles(triage_root)["soc"],
        {"incident": json.dumps({"host": "host-a"})},
        indicators=frozenset({"192.0.2.1"}),
        assets=frozenset({"host-a"}),
    )
    assert calls == ["host-a"]
    assert not report.incomplete
    assert report.sources["mcp:1"] == "inventory.lookup_host"
    [response] = [
        message.content for message in model.received
        if isinstance(message, ToolMessage) and message.name == "inventory__lookup_host"
    ]
    assert "test laptop" in response
    assert "private_field" not in response
    assert "must stay on the MCP server" not in response

    _script_model(
        monkeypatch, ("inventory__lookup_host", {"value": "192.0.2.1"}), _assessment(["incident"])
    )
    report = await triage_agent.investigate(
        load_profiles(triage_root)["soc"],
        {"incident": json.dumps({"host": "host-a"})},
        indicators=frozenset({"192.0.2.1"}),
        assets=frozenset({"host-a"}),
    )
    assert calls == ["host-a"]
    assert report.incomplete
    assert any("outside the incident scope" in gap for gap in report.assessment.gaps)

    role = "X" * triage_agent.MAX_TOOL_TEXT
    _script_model(
        monkeypatch, ("inventory__lookup_host", {"value": "host-a"}), _assessment(["incident"])
    )
    report = await triage_agent.investigate(
        load_profiles(triage_root)["soc"],
        {"incident": "Reporter details"},
        indicators=frozenset(),
        assets=frozenset({"host-a"}),
    )
    assert report.incomplete
    assert "mcp:1" not in report.sources


async def test_clipped_evidence_makes_assessment_incomplete(triage_root, monkeypatch):
    _script_model(monkeypatch, ("read_evidence", {"ref": "A1"}), _assessment(["A1"]))
    report = await triage_agent.investigate(
        load_profiles(triage_root)["soc"],
        {"incident": "Reported incident", "A1": "X" * (triage_agent.MAX_TOOL_TEXT + 1)},
        indicators=frozenset(),
        assets=frozenset(),
    )
    assert report.incomplete
