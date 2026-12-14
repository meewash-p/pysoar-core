import httpx
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from opensoar.config import Settings, settings
from opensoar.integrations.ai_triage_provider import AiTriageProvider, with_saved_provider_key


def test_legacy_triage_base_url_can_come_from_dotenv(tmp_path, monkeypatch):
    for key in ("OPENAI_API_BASE", "OPENAI_BASE_URL", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENAI_BASE_URL=https://models.example.net/v1\nOPENAI_API_KEY=test-key\n",
        encoding="utf-8",
    )
    config = Settings(_env_file=env_file)
    assert config.openai_api_base == "https://models.example.net/v1"
    assert config.openai_api_key == "test-key"


def test_cloudflare_provider_preserves_model_and_selects_gateway():
    provider = AiTriageProvider({
        "api_key": "test-token",
        "model": "google-ai-studio/gemini-2.5-flash",
        "account_id": "a" * 32,
        "gateway_id": "my-gateway",
    })

    assert provider.model == "google-ai-studio/gemini-2.5-flash"
    assert provider.base_url == f"https://api.cloudflare.com/client/v4/accounts/{'a' * 32}/ai/v1"
    assert provider.headers == {"cf-aig-gateway-id": "my-gateway"}


def test_provider_does_not_accept_custom_endpoints():
    with pytest.raises(ValueError, match="AI_TRIAGE_PROVIDER_ENDPOINTS"):
        AiTriageProvider({"api_key": "test-token", "model": "gpt-4o", "base_url": "https://example.com"})


async def test_azure_v1_sends_api_key_header_without_bearer():
    azure = AiTriageProvider({
        "provider": "azure", "base_url": "https://example.openai.azure.com",
        "api_key": "azure-test-key", "models": ["example-deployment"],
    })
    assert azure.base_url == "https://example.openai.azure.com/openai/v1"
    assert azure.request_headers == {"api-key": "azure-test-key"}
    request = httpx.Request("POST", azure.base_url, headers={"Authorization": "Bearer example"})
    await azure.strip_bearer(request)
    assert "Authorization" not in request.headers


def test_stored_key_is_bound_to_base_url_and_authentication(monkeypatch):
    endpoint = "https://gateway.example.test/v1"
    other = "https://second.example.test/v1"
    monkeypatch.setattr(settings, "ai_triage_provider_endpoints", [endpoint, other])
    form = {"provider": "custom", "base_url": endpoint}
    saved = {**form, "models": ["old-model"], "api_key": "existing-secret"}
    assert with_saved_provider_key(form, saved)["api_key"] == "existing-secret"
    for changed in (
        {**form, "base_url": other},
        {**form, "auth_mode": "header", "auth_header": "X-API-Key"},
    ):
        with pytest.raises(ValueError, match="changing the provider"):
            with_saved_provider_key(changed, saved)


async def test_discovery_reads_models_from_configured_endpoint_without_following_redirects(monkeypatch):
    async def models(request):
        assert request.headers.get("X-API-Key") == "test-key"
        assert "Authorization" not in request.headers
        return web.json_response({"data": [{"id": "proxy/chat"}, {"id": "invalid id"}]})

    async def redirect(_request):
        raise web.HTTPFound("/v1/models")

    app = web.Application()
    app.router.add_get("/v1/models", models)
    app.router.add_get("/redirect/models", redirect)
    async with TestServer(app) as server:
        base_url = str(server.make_url("/v1"))
        redirect_url = str(server.make_url("/redirect"))
        monkeypatch.setattr(settings, "ai_triage_provider_endpoints", [base_url, redirect_url])
        config = {
            "provider": "custom", "base_url": base_url, "api_key": "test-key",
            "auth_mode": "header", "auth_header": "X-API-Key",
        }
        assert await AiTriageProvider(config, discovery=True).list_models() == (["proxy/chat"], "endpoint")
        with pytest.raises(ValueError, match="HTTP 302"):
            await AiTriageProvider(
                {**config, "base_url": redirect_url}, discovery=True,
            ).list_models()


async def test_cloudflare_catalog_suggestions_do_not_receive_the_token(monkeypatch):
    async def unavailable(request):
        assert request.headers.get("Authorization") == "Bearer cf-test-key"
        return web.Response(status=404)

    async def public_catalog(request):
        assert "Authorization" not in request.headers
        assert "cf-aig-gateway-id" not in request.headers
        return web.json_response({"cloudflare-ai-gateway": {"models": {
            "chat": {"id": "google/gemini", "tool_call": True},
            "image": {"id": "google/image", "tool_call": False},
        }}})

    app = web.Application()
    app.router.add_get("/models", unavailable)
    app.router.add_get("/catalog", public_catalog)
    async with TestServer(app) as server:
        provider = AiTriageProvider({
            "provider": "cloudflare", "account_id": "a" * 32, "gateway_id": "test-gateway",
            "api_key": "cf-test-key",
        }, discovery=True)
        provider.base_url = str(server.make_url("/")).rstrip("/")
        monkeypatch.setattr(
            "opensoar.integrations.ai_triage_provider._CATALOG_URL", str(server.make_url("/catalog")),
        )
        assert await provider.list_models() == (["google/gemini"], "catalog")


def test_direct_gemini_routes_to_google():
    provider = AiTriageProvider({
        "provider": "gemini", "api_key": "test-token", "model": "gemini-4-hydrogen",
    })
    assert provider.base_url == "https://generativelanguage.googleapis.com/v1beta/openai"
    assert provider.model == "gemini-4-hydrogen"
    assert provider.headers == {}


def test_litellm_uses_deployment_url(monkeypatch):
    config = {"provider": "litellm", "api_key": "test-token", "model": "soc-model"}
    monkeypatch.setattr(settings, "triage_litellm_url", None)
    with pytest.raises(ValueError, match="TRIAGE_LITELLM_URL"):
        AiTriageProvider(config)

    monkeypatch.setattr(settings, "triage_litellm_url", "http://litellm:4000/v1/")
    provider = AiTriageProvider(config)
    assert provider.base_url == "http://litellm:4000/v1"
    assert provider.model == "soc-model"


def test_provider_preserves_model_order():
    provider = AiTriageProvider({
        "provider": "gemini", "api_key": "test-token", "models": ["fast-model", "deep-model"],
    })
    assert provider.models == ("fast-model", "deep-model")
    assert provider.model == "fast-model"


@pytest.mark.parametrize("models", [[], ["same", "same"], ["untrusted model"]])
def test_provider_rejects_invalid_model_lists(models):
    with pytest.raises(ValueError):
        AiTriageProvider({"api_key": "test-token", "models": models})
