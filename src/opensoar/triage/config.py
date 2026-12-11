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

from opensoar.triage.contracts import AgentId

MAX_FILE_BYTES = 16_384
MAX_INSTRUCTIONS = 4_000
_MCP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,29}")
Description = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=400)]


class TriageConfigError(ValueError):
    pass


class _Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _AgentMetadata(_Metadata):
    description: Description
    model: Annotated[str, StringConstraints(pattern=r"^openai:[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$")]
    skills: list[AgentId] = Field(default_factory=list, max_length=4)
    tools: list[str] = Field(default_factory=list, max_length=8)


class _SkillMetadata(_Metadata):
    name: AgentId
    description: Description


class _ToolMetadata(_Metadata):
    argument: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z_][a-zA-Z0-9_]{0,49}$")]
    scope: Literal["asset", "indicator"]
    description: Description
    response_fields: tuple[
        Annotated[str, StringConstraints(pattern=r"^[a-zA-Z_][a-zA-Z0-9_-]{0,49}$")], ...
    ] = Field(min_length=1, max_length=12)


class _ServerMetadata(_Metadata):
    url: str
    bearer_env: Annotated[str, StringConstraints(pattern=r"^TRIAGE_[A-Z0-9_]{1,56}$")] | None = None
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
    servers: dict[str, _ServerMetadata]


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


def _mcp_tools(root: Path) -> dict[str, McpTool]:
    path = root / "mcp.toml"
    if not path.exists():
        return {}
    source = _read(root, path)
    try:
        catalog = _Catalog.model_validate(tomllib.loads(source))
        tools = {}
        names = set()
        for server, config in catalog.servers.items():
            if not _MCP_NAME.fullmatch(server):
                raise ValueError
            for name, tool in config.tools.items():
                if not _MCP_NAME.fullmatch(name):
                    raise ValueError
                spec = McpTool(server, name, config.url, config.bearer_env, **tool.model_dump())
                if spec.model_name in names:
                    raise ValueError
                names.add(spec.model_name)
                tools[spec.qualified_name] = spec
        return tools
    except (ValueError, ValidationError):
        raise TriageConfigError("Invalid MCP configuration") from None


def load_profiles(root: Path) -> dict[str, AgentProfile]:
    root = root.resolve()
    if not (root / "agents").is_dir():
        raise TriageConfigError("The triage directory must contain an agents directory")
    available_tools = _mcp_tools(root)
    profiles = {}
    for path in sorted((root / "agents").glob("*.md")):
        metadata, body = _markdown(root, path)
        try:
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", path.stem):
                raise ValueError
            agent = _AgentMetadata.model_validate(metadata)
            tools = tuple(available_tools[name] for name in dict.fromkeys(agent.tools))
            skills = []
            for name in dict.fromkeys(agent.skills):
                meta, instructions = _markdown(root, root / "skills" / name / "SKILL.md")
                skill = _SkillMetadata.model_validate(meta)
                if skill.name != name:
                    raise ValueError
                skills.append(Skill(name, skill.description, instructions))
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
