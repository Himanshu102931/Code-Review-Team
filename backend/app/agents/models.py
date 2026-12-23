from dataclasses import dataclass

from google.genai.types import HttpRetryOptions
from openai import AsyncOpenAI
from pydantic_ai import Agent
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.google import GoogleModel
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.google import GoogleProvider
from pydantic_ai.providers.openai import OpenAIProvider
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import UsageLimits

from app.auth import AuthContext
from app.config import Settings, get_settings

PROVIDER_URLS = {
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}


@dataclass(frozen=True)
class ModelPlan:
    model: object
    names: tuple[str, ...]
    clients: tuple[AsyncOpenAI, ...] = ()

    async def close(self) -> None:
        for client in self.clients:
            await client.close()


def _google(name: str, api_key: str) -> GoogleModel:
    provider = GoogleProvider(
        api_key=api_key,
        retry_options=HttpRetryOptions(attempts=2, http_status_codes=[429]),
    )
    return GoogleModel(name, provider=provider)


def _openai_compatible(
    provider_name: str, name: str, api_key: str
) -> tuple[OpenAIChatModel, AsyncOpenAI]:
    client = AsyncOpenAI(
        base_url=PROVIDER_URLS[provider_name],
        api_key=api_key,
        max_retries=1,
    )
    return OpenAIChatModel(name, provider=OpenAIProvider(openai_client=client)), client


def _configured_models(
    settings: Settings, role: str
) -> list[tuple[str, object, AsyncOpenAI | None]]:
    models: list[tuple[str, object, AsyncOpenAI | None]] = []
    if settings.gemini_api_key and settings.gemini_api_key.get_secret_value().strip():
        model_name = (
            settings.gemini_router_model if role == "router" else settings.gemini_primary_model
        )
        models.append(
            (
                f"gemini:{model_name}",
                _google(model_name, settings.gemini_api_key.get_secret_value()),
                None,
            )
        )
    if settings.groq_api_key and settings.groq_api_key.get_secret_value().strip():
        models.append(
            (
                f"groq:{settings.groq_model}",
                *_openai_compatible(
                    "groq", settings.groq_model, settings.groq_api_key.get_secret_value()
                ),
            )
        )
    if settings.openrouter_api_key and settings.openrouter_api_key.get_secret_value().strip():
        models.append(
            (
                f"openrouter:{settings.openrouter_model}",
                *_openai_compatible(
                    "openrouter",
                    settings.openrouter_model,
                    settings.openrouter_api_key.get_secret_value(),
                ),
            )
        )
    return models


def _byok_model(
    auth: AuthContext, settings: Settings, role: str
) -> tuple[str, object, AsyncOpenAI | None]:
    if auth.provider_key is None or auth.provider is None:
        raise ValueError("BYOK provider and key must be supplied together")
    key = auth.provider_key.get_secret_value()
    if auth.provider == "gemini":
        model_name = (
            settings.gemini_router_model if role == "router" else settings.gemini_primary_model
        )
        return f"gemini:{model_name}", _google(model_name, key), None
    model_name = settings.groq_model if auth.provider == "groq" else settings.openrouter_model
    model, client = _openai_compatible(auth.provider, model_name, key)
    return f"{auth.provider}:{model_name}", model, client


def resolve_model_plan(auth: AuthContext, role: str) -> ModelPlan:
    settings = get_settings()
    if auth.provider_key is not None:
        name, model, client = _byok_model(auth, settings, role)
        return ModelPlan(model, (name,), (client,) if client else ())
    configured = _configured_models(settings, role)
    if not configured:
        raise ValueError("No LLM provider key is configured; set a server key or use BYOK headers")
    names, models, clients = zip(*configured, strict=True)
    model = models[0] if len(models) == 1 else FallbackModel(models[0], *models[1:])
    return ModelPlan(model, tuple(names), tuple(client for client in clients if client))


def make_agent(
    output_type: type,
    auth: AuthContext,
    role: str,
    instructions: str,
) -> tuple[Agent, ModelPlan]:
    settings = get_settings()
    plan = resolve_model_plan(auth, role)
    agent = Agent(
        plan.model,
        output_type=output_type,
        instructions=instructions,
        model_settings=ModelSettings(timeout=settings.llm_timeout_seconds),
        retries=1,
    )
    return agent, plan


def usage_limits() -> UsageLimits:
    return UsageLimits(request_limit=3)
