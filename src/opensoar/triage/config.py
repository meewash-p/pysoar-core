from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.config import settings
from opensoar.integrations.ai_triage_provider import AiTriageProvider, load_ai_triage_provider
from opensoar.triage.contracts import MODEL_ID_PATTERN, AgentId

MAX_FILE_BYTES = 16_384
MAX_INSTRUCTIONS = 4_000
_MCP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,29}")
MAX_AGENT_TOOLS = 8
Description = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=400)]


class TriageConfigError(ValueError):
    pass


class _Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _AgentMetadata(_Metadata):
    description: Description
    model: Annotated[str, StringConstraints(pattern=f"^openai:{MODEL_ID_PATTERN}$")]
    skills: list[AgentId] = Field(default_factory=list, max_length=4)
    tools: list[str] | None = Field(default=None, max_length=MAX_AGENT_TOOLS)


class _SkillMetadata(_Metadata):
    name: AgentId
    description: Description
    tools: list[str] = Field(default_factory=list, max_length=MAX_AGENT_TOOLS)  # Legacy frontmatter.


class _ToolMetadata(_Metadata):
    argument: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z_][a-zA-Z0-9_]{0,49}$")]
    scope: Literal["asset", "indicator"]
    description: Description
    response_fields: tuple[
        Annotated[str, StringConstraints(pattern=r"^[a-zA-Z_][a-zA-Z0-9_-]{0,49}$")], ...
    ] = Field(min_length=1, max_length=12)


class McpServerConfig(_Metadata):
    url: str
    bearer_env: Annotated[str, StringConstraints(pattern=r"^(?:AI_TRIAGE|TRIAGE)_[A-Z0-9_]{1,56}$")] | None = None
    tools: dict[str, _ToolMetadata]

    @field_validator("url")
    @classmethod
    def https_only(cls, url: str) -> str:
        parts = urlsplit(url)
        if (
            len(url) > 500
            or parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or any(char.isspace() for char in url)
        ):
            raise ValueError(
                "Expected an HTTPS MCP endpoint without credentials or query parameters"
            )
        # Accessing port also rejects malformed port numbers.
        _ = parts.port
        return url


class _Catalog(_Metadata):
    servers: dict[str, McpServerConfig]


@dataclass(frozen=True)
class Skill:
    id: str
    description: str
    instructions: str


@dataclass(frozen=True)
class McpTool:
    server: str
    name: str
    url: str
    bearer_env: str | None
    argument: str
    scope: Literal["asset", "indicator"]
    description: str
    response_fields: tuple[str, ...]

    @property
    def qualified_name(self) -> str:
        return f"{self.server}.{self.name}"

    @property
    def model_name(self) -> str:
        return f"{self.server}__{self.name}"


@dataclass(frozen=True)
class AgentProfile:
    id: str
    description: str
    model: str
    instructions: str
    skills: tuple[Skill, ...]
    tools: tuple[McpTool, ...]
    digest: str


@dataclass(frozen=True)
class TriageCatalog:
    profiles: dict[str, AgentProfile]
    default_agent: str | None
    provider: AiTriageProvider | None

    @property
    def models(self) -> tuple[str, ...]:
        return self.provider.models if self.provider else ()

    @property
    def provider_source(self) -> str | None:
        if self.provider is not None:
            return "settings"
        return "environment" if settings.openai_api_key and self.profiles else None


def _builtin_profile(provider: AiTriageProvider, tools: tuple[McpTool, ...]) -> AgentProfile:
    instructions = (
        "Review the linked evidence before proposing a severity. Separate observed facts "
        "from inferences and identify affected assets, evidence gaps, and defensive next steps."
    )
    return AgentProfile(
        "soc-triage", "Assess an incident using linked evidence.", f"openai:{provider.model}",
        instructions, (), tools, hashlib.sha256(repr((instructions, tools)).encode()).hexdigest(),
    )


async def load_catalog(session: AsyncSession) -> TriageCatalog:
    from opensoar.integrations.ai_triage_mcp import load_ai_triage_mcp_tools

    provider = await load_ai_triage_provider(session)
    if provider is not None and not provider.models:
        raise TriageConfigError("Enable a model on the AI provider")
    tools = await load_ai_triage_mcp_tools(session)
    profiles = {}
    if settings.triage_agent_dir:
        profiles = load_profiles(Path(settings.triage_agent_dir), tools)
    elif provider is not None:
        profile = _builtin_profile(provider, tools)
        profiles[profile.id] = profile
    default_agent = None
    if profiles:
        default_agent = settings.triage_default_agent or next(iter(profiles))
    if default_agent is not None and default_agent not in profiles:
        raise TriageConfigError("The default AI triage assistant is unknown")
    return TriageCatalog(profiles, default_agent, provider)


def _read(root: Path, path: Path) -> str:
    if not path.resolve().is_relative_to(root):
        raise TriageConfigError("Triage definition is outside the configured directory")
    if not path.is_file():
        raise TriageConfigError("A configured triage definition is missing")
    try:
        with path.open("rb") as file:
            data = file.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise TriageConfigError("A triage definition exceeds the size limit")
        return data.decode("utf-8")
    except (OSError, UnicodeError):
        raise TriageConfigError("A triage definition could not be read") from None


def _markdown(root: Path, path: Path) -> tuple[dict, str]:
    import yaml

    lines = _read(root, path).splitlines()
    try:
        end = lines.index("---", 1)
        if not lines or lines[0] != "---":
            raise ValueError
        metadata = yaml.safe_load("\n".join(lines[1:end]))
    except (ValueError, yaml.YAMLError):
        raise TriageConfigError("Triage Markdown requires valid YAML frontmatter") from None
    body = "\n".join(lines[end + 1 :]).strip()
    if not isinstance(metadata, dict) or not 1 <= len(body) <= MAX_INSTRUCTIONS:
        raise TriageConfigError("A triage Markdown definition has invalid metadata or instructions")
    return metadata, body


def server_tools(server: str, config: McpServerConfig, bearer_env: str | None) -> tuple[McpTool, ...]:
    if not _MCP_NAME.fullmatch(server) or any(not _MCP_NAME.fullmatch(name) for name in config.tools):
        raise TriageConfigError("Invalid MCP server or tool name")
    return tuple(
        McpTool(server, name, config.url, bearer_env, **tool.model_dump())
        for name, tool in config.tools.items()
    )


def _mcp_tools(root: Path) -> dict[str, McpTool]:
    path = root / "mcp.toml"
    if not path.exists():
        return {}
    source = _read(root, path)
    try:
        catalog = _Catalog.model_validate(tomllib.loads(source))
        return {
            spec.qualified_name: spec
            for server, config in catalog.servers.items()
            for spec in server_tools(server, config, config.bearer_env)
        }
    except (ValueError, ValidationError):
        raise TriageConfigError("Invalid MCP configuration") from None


def load_profiles(root: Path, registered_tools: tuple[McpTool, ...] = ()) -> dict[str, AgentProfile]:
    root = root.resolve()
    if not (root / "agents").is_dir():
        raise TriageConfigError("The triage directory must contain an agents directory")
    available_tools = _mcp_tools(root)
    file_servers = {tool.server for tool in available_tools.values()}
    if any(tool.server in file_servers for tool in registered_tools):
        raise TriageConfigError("Use distinct names for saved and file-based MCP servers")
    available_tools.update({tool.qualified_name: tool for tool in registered_tools})
    if len({tool.model_name for tool in available_tools.values()}) != len(available_tools):
        raise TriageConfigError("MCP tool names conflict")
    profiles = {}
    for path in sorted((root / "agents").glob("*.md")):
        metadata, body = _markdown(root, path)
        try:
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", path.stem):
                raise ValueError
            agent = _AgentMetadata.model_validate(metadata)
            skills = []
            for name in dict.fromkeys(agent.skills):
                meta, instructions = _markdown(root, root / "skills" / name / "SKILL.md")
                skill = _SkillMetadata.model_validate(meta)
                if skill.name != name:
                    raise ValueError
                skills.append(Skill(name, skill.description, instructions))
            names = available_tools if agent.tools is None else dict.fromkeys(agent.tools)
            tools = tuple(available_tools[name] for name in names)
        except (ValidationError, KeyError):
            raise TriageConfigError("Invalid agent, skill, or tool selection") from None
        except TriageConfigError:
            raise
        except ValueError:
            raise TriageConfigError("Invalid agent or skill identifier") from None
        digest = hashlib.sha256(
            repr((path.stem, agent.model_dump(), body, skills, tools)).encode()
        ).hexdigest()
        profiles[path.stem] = AgentProfile(
            path.stem, agent.description, agent.model, body, tuple(skills), tools, digest
        )
    return profiles
