import json
import re
from typing import Annotated, Literal
from urllib.parse import urlsplit

import aiohttp
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from opensoar.config import settings
from opensoar.integrations.base import HealthCheckResult
from opensoar.models.integration import IntegrationInstance
from opensoar.triage.contracts import MODEL_ID_PATTERN, ModelId

ProviderKind = Literal["openai", "gemini", "cloudflare", "azure", "litellm", "custom"]
AuthMode = Literal["bearer", "header", "none"]
_OPENAI_URL = "https://api.openai.com/v1"
_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
_CATALOG_URL = "https://models.dev/api.json"


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: ProviderKind | None = None
    api_key: SecretStr | None = None
    base_url: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = None
    auth_mode: AuthMode | None = None
    auth_header: Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9-]{0,62}$")] | None = None
    model: ModelId | None = None
    models: list[ModelId] | None = Field(default=None, min_length=1, max_length=20)
    enabled_models: list[ModelId] | None = Field(default=None, max_length=20)
    account_id: Annotated[str, StringConstraints(pattern=r"^[a-fA-F0-9]{32}$")] | None = None
    gateway_id: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_-]{1,64}$")] | None = None

    @property
    def kind(self) -> ProviderKind:
        return self.provider or ("cloudflare" if self.account_id else "openai")

    @property
    def authentication(self) -> AuthMode:
        return self.auth_mode or ("header" if self.kind == "azure" else "bearer")


def _base_url(value: str, kind: ProviderKind) -> str:
    url = value.rstrip("/")
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"https", "http"} or not parts.hostname
            or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or any(c.isspace() or c in "\\?#" for c in value)
        ):
            raise ValueError
        port = parts.port
    except ValueError:
        raise ValueError("Enter an HTTP(S) base URL without credentials, query, or fragment") from None
    if kind == "azure" and not parts.path:
        url += "/openai/v1"
    approved = {endpoint.rstrip("/") for endpoint in settings.ai_triage_provider_endpoints}
    if kind == "litellm" and settings.triage_litellm_url:
        approved.add(settings.triage_litellm_url.rstrip("/"))
    azure = (
        kind == "azure" and parts.scheme == "https" and port in {None, 443}
        and parts.path in {"", "/openai/v1"}
        and re.fullmatch(r"[a-z0-9-]+\.(openai\.azure\.com|services\.ai\.azure\.com)", parts.hostname)
    )
    if url not in {_OPENAI_URL, _GEMINI_URL} and url not in approved and not azure:
        raise ValueError("Approve this exact base URL in AI_TRIAGE_PROVIDER_ENDPOINTS")
    return url


def provider_settings(config: dict) -> dict | None:
    try:
        data = _Config.model_validate(config)
    except ValidationError:
        return None
    return {
        "provider": data.kind,
        "models": data.models or ([data.model] if data.model else []),
        "enabled_models": data.enabled_models,
        "account_id": data.account_id,
        "gateway_id": data.gateway_id,
        "base_url": data.base_url,
        "auth_mode": data.authentication,
        "auth_header": (data.auth_header or ("api-key" if data.kind == "azure" else None))
        if data.authentication == "header" else None,
        "has_api_key": bool(data.api_key and data.api_key.get_secret_value()),
    }


class AiTriageProvider:
    integration_type = "ai_triage_provider"
    legacy_integration_type = "ai_triage"
    integration_types = (integration_type, legacy_integration_type)

    def __init__(self, config: dict, *, discovery: bool = False) -> None:
        try:
            data = _Config.model_validate(config)
        except ValidationError:
            raise ValueError("Invalid AI triage provider configuration") from None
        models = [data.model] if data.model is not None else data.models
        if (not models and not discovery) or (data.model is not None and data.models is not None):
            raise ValueError("Supply either model or models")
        models = models or []
        if len(set(models)) != len(models):
            raise ValueError("Model IDs must be unique")
        enabled = data.enabled_models
        if enabled is not None and (not set(enabled) <= set(models) or len(enabled) != len(set(enabled))):
            raise ValueError("Enabled models must be unique IDs from the configured model list")
        token = data.api_key.get_secret_value() if data.api_key else ""
        provider = data.kind
        self.kind = provider
        self.auth_mode = data.authentication
        if self.auth_mode == "none":
            if provider not in {"litellm", "custom"} or token:
                raise ValueError("No authentication is only supported for keyless gateways")
        elif not re.fullmatch(r"[!-~]{1,1024}", token):
            raise ValueError("Enter a valid provider key or token")
        if provider == "cloudflare" and not data.account_id:
            raise ValueError("Cloudflare requires an account ID")
        if provider != "cloudflare" and (data.account_id or data.gateway_id):
            raise ValueError("Cloudflare IDs require the Cloudflare provider")

        self.api_key = token
        self.models = tuple(model for model in models if enabled is None or model in enabled)
        self.model = next(iter(self.models), None)
        self.base_url = _OPENAI_URL
        self.headers = {}
        if provider == "gemini":
            self.base_url = _GEMINI_URL
        elif provider == "cloudflare":
            if data.base_url:
                raise ValueError("Cloudflare's base URL comes from its account ID")
            self.base_url = f"https://api.cloudflare.com/client/v4/accounts/{data.account_id}/ai/v1"
            if data.gateway_id:
                self.headers = {"cf-aig-gateway-id": data.gateway_id}
        url = data.base_url or (settings.triage_litellm_url if provider == "litellm" else None)
        if url:
            self.base_url = _base_url(url, provider)
        elif provider in {"azure", "litellm", "custom"}:
            raise ValueError("Enter a base URL or set TRIAGE_LITELLM_URL for LiteLLM")
        self.auth_header = None
        if self.auth_mode == "header":
            header = data.auth_header or ("api-key" if provider == "azure" else "")
            normalized = header.lower()
            if not normalized.startswith("x-") and normalized not in {
                "api-key", "ocp-apim-subscription-key", "cf-aig-authorization",
            }:
                raise ValueError("Enter an API key header such as api-key or X-API-Key")
            if normalized.startswith("x-forwarded-") or normalized in {
                "x-host", "x-http-method", "x-http-method-override", "x-method-override",
                "x-original-host", "x-original-url", "x-rewrite-url",
            }:
                raise ValueError("Choose a credential header rather than a proxy routing header")
            self.auth_header = normalized
            self.headers[header] = token

    @property
    def credential_scope(self) -> tuple:
        return self.kind, self.base_url, self.auth_mode, self.auth_header, self.headers.get("cf-aig-gateway-id")

    @property
    def request_headers(self) -> dict[str, str]:
        if self.auth_mode == "bearer":
            return {**self.headers, "Authorization": f"Bearer {self.api_key}"}
        return self.headers

    async def strip_bearer(self, request) -> None:
        if self.auth_mode != "bearer":
            request.headers.pop("Authorization", None)

    async def list_models(self) -> tuple[list[str], str]:
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=15), trust_env=True,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as session:
                async with session.get(
                    f"{self.base_url}/models", headers=self.request_headers, allow_redirects=False,
                ) as response:
                    if response.status == 200:
                        payload = await _read_json(response, 2_000_000)
                        rows = payload.get("data") if isinstance(payload, dict) else None
                        if not isinstance(rows, list):
                            raise ValueError("This endpoint did not return an OpenAI model list")
                        return _model_ids(rows), "endpoint"
                    if response.status not in {404, 405, 501}:
                        raise ValueError(f"Model discovery returned HTTP {response.status}")
                if self.kind == "cloudflare":
                    async with session.get(_CATALOG_URL, allow_redirects=False) as response:
                        if response.status != 200:
                            raise ValueError("Cloudflare's public model catalog is unavailable")
                        payload = await _read_json(response, 12_000_000)
                        models = payload["cloudflare-ai-gateway"]["models"]
                        return _model_ids(row for row in models.values() if row.get("tool_call")), "catalog"
                raise ValueError("This endpoint does not expose a model list. Enter model IDs manually.")
        except (aiohttp.ClientError, TimeoutError, KeyError, TypeError, AttributeError):
            raise ValueError("Could not load models. Check the endpoint or enter IDs manually.") from None

    async def health_check(self) -> HealthCheckResult:
        if self.model is None:
            return HealthCheckResult(False, "Enable a model before checking the provider")
        try:
            async with (
                aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=15), trust_env=True,
                ) as session,
                session.post(
                    f"{self.base_url}/chat/completions",
                    headers=self.request_headers,
                    json={
                        "model": self.model,
                        "messages": [{"role": "user", "content": "Reply with OK."}],
                    },
                    allow_redirects=False,
                ) as response,
            ):
                if response.status == 200:
                    return HealthCheckResult(True, "Model responded")
                return HealthCheckResult(False, f"Provider returned HTTP {response.status}")
        except (aiohttp.ClientError, TimeoutError):
            return HealthCheckResult(False, "Could not reach the model provider")


async def _read_json(response: aiohttp.ClientResponse, limit: int):
    data = bytearray()
    async for chunk in response.content.iter_chunked(65_536):
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("Model list is too large. Enter model IDs manually.")
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError("The provider did not return a valid model list") from None


def _model_ids(rows) -> list[str]:
    ids = {
        model for row in rows
        if isinstance(row, dict) and isinstance(model := row.get("id"), str)
        and re.fullmatch(MODEL_ID_PATTERN, model)
    }
    return sorted(ids)[:500]


def with_saved_provider_key(config: dict, saved: dict) -> dict:
    if "api_key" in config or config.get("auth_mode") == "none" or not saved.get("api_key"):
        return config
    candidate = {**config, "api_key": saved["api_key"]}
    if AiTriageProvider(candidate, discovery=True).credential_scope != AiTriageProvider(
        saved, discovery=True,
    ).credential_scope:
        raise ValueError("Enter a key when changing the provider endpoint or authentication")
    return candidate


async def load_ai_triage_provider(session: AsyncSession) -> AiTriageProvider | None:
    configs = (await session.scalars(
        select(IntegrationInstance.config).where(
            IntegrationInstance.integration_type.in_(AiTriageProvider.integration_types),
            IntegrationInstance.enabled.is_(True),
            IntegrationInstance.tenant_id.is_(None),
            IntegrationInstance.partner.is_(None),
        ).limit(2)
    )).all()
    if len(configs) > 1:
        raise ValueError("Enable only one AI triage provider in Settings")
    return AiTriageProvider(configs[0]) if configs else None
