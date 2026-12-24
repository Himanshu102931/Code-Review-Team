from types import SimpleNamespace

import pytest
from conftest import mini_zip, parse_sse
from pydantic import SecretStr
from pydantic_ai.exceptions import FallbackExceptionGroup, ModelHTTPError
from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.test import TestModel

from app.agents import models
from app.agents.models import _google
from app.agents.team import _result_model_names
from app.auth import AuthContext, issue_key
from app.config import Settings


class MockProviderModel(Model):
    def __init__(self, name: str, fail_status: int | None = None):
        super().__init__()
        self.name = name
        self.fail_status = fail_status
        self.calls = 0

    @property
    def model_name(self) -> str:
        return self.name

    @property
    def system(self) -> str:
        return "mock"

    async def request(self, messages, model_settings, model_request_parameters):
        self.calls += 1
        if self.fail_status:
            raise ModelHTTPError(self.fail_status, self.name, body={"key": "fake-secret"})
        return ModelResponse(
            parts=[TextPart(content="fallback answered")],
            model_name=self.name,
            model_id=f"mock:{self.name}",
        )


def _headers(raw_key: str) -> dict[str, str]:
    return {"X-API-Key": raw_key}


def _ingest(client, raw_key: str, data: bytes) -> str:
    response = client.post(
        "/v1/repos/ingest",
        headers=_headers(raw_key),
        files={"file": ("repo.zip", data, "application/zip")},
    )
    assert response.status_code == 200, response.text
    return response.json()["repo_id"]


def _ask(client, raw_key: str, payload: dict) -> list[tuple[str, dict]]:
    with client.stream(
        "POST", "/v1/agent/ask", headers=_headers(raw_key), json=payload, timeout=30
    ) as response:
        assert response.status_code == 200, response.read()
        return parse_sse(response.iter_lines())


@pytest.mark.parametrize("second_status", [None, 503])
async def test_composed_fallback_after_503(second_status, monkeypatch):
    order = []
    primary = MockProviderModel("mock-primary", fail_status=503)
    fallback = MockProviderModel("mock-fallback", fail_status=second_status)
    request = MockProviderModel.request

    async def tracked(model, *args, **kwargs):
        order.append(model.model_name)
        return await request(model, *args, **kwargs)

    monkeypatch.setattr(MockProviderModel, "request", tracked)
    plan = FallbackModel(primary, fallback)
    messages = [ModelRequest(parts=[UserPromptPart(content="Return a short response.")])]
    if second_status:
        with pytest.raises(FallbackExceptionGroup) as failed:
            await plan.request(messages, None, ModelRequestParameters())
        assert [error.status_code for error in failed.value.exceptions] == [503, 503]
    else:
        response = await plan.request(messages, None, ModelRequestParameters())
        assert response.parts[0].content == "fallback answered"
    assert order == ["mock-primary", "mock-fallback"]
    assert primary.calls == fallback.calls == 1


def test_google_retry_options_are_bounded_and_exponential(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(
        "app.agents.models.GoogleProvider",
        lambda **kwargs: captured.update(kwargs) or SimpleNamespace(**kwargs),
    )
    monkeypatch.setattr(
        "app.agents.models.GoogleModel",
        lambda name, provider: SimpleNamespace(name=name, provider=provider),
    )

    _google("mock-model", "fake-local-provider-key")
    options = captured["retry_options"]
    assert options.attempts == 3
    assert options.http_status_codes == [429, 500, 502, 503, 504]
    assert options.initial_delay > 0
    assert options.exp_base > 1


def test_result_model_names_only_include_models_with_responses() -> None:
    result = SimpleNamespace(
        new_messages=lambda: [
            SimpleNamespace(model_id="gemini:secondary"),
            SimpleNamespace(model_id=None),
        ]
    )

    assert _result_model_names(result) == ["gemini:secondary"]


@pytest.mark.parametrize("byok", [False, True])
def test_gemini_plan_includes_primary_and_fallback(
    byok: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(
        _env_file=None,
        gemini_api_key=None if byok else SecretStr("fake-server-key"),
        gemini_primary_model="mock-primary",
        gemini_fallback_model="mock-fallback",
    )
    monkeypatch.setattr(models, "get_settings", lambda: settings)
    monkeypatch.setattr(models, "_google", lambda name, api_key: TestModel())
    auth = AuthContext(
        "mock-key",
        "gemini" if byok else None,
        SecretStr("fake-byok-key") if byok else None,
    )

    plan = models.resolve_model_plan(auth, "analysis")

    assert plan.names == ("gemini:mock-primary", "gemini:mock-fallback")
    assert isinstance(plan.model, FallbackModel)


def test_all_model_failures_emit_safe_error_event(
    quiet_review, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from app.main import app
    from app.repo.static_checks import SecretRedactor, StaticReport

    failures = FallbackExceptionGroup(
        "all mock providers failed",
        [
            ModelHTTPError(503, "gemini:primary", body={"key": "fake-secret"}),
            ModelHTTPError(503, "gemini:fallback", body={"key": "fake-secret"}),
        ],
    )

    class FailedGraph:
        async def run(self, *, inputs):
            raise failures

    monkeypatch.setattr("app.main.REVIEW_GRAPH", FailedGraph())
    monkeypatch.setattr(
        "app.main.run_static_checks",
        lambda repo: StaticReport([], ["mock-scan"], [], SecretRedactor()),
    )
    _, raw_key = issue_key("fallback-test")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        events = _ask(
            client, raw_key, {"repo_id": repo_id, "query": "summarize", "mode": "summary"}
        )

    error = dict(events)["error"]
    assert error["status_code"] == 503
    assert error["provider"] == "gemini"
    assert "fake-secret" not in str(error)


def test_successful_review_emits_result_event(
    quiet_review, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from app.main import app
    from app.repo.static_checks import SecretRedactor, StaticReport

    monkeypatch.setattr(
        "app.main.run_static_checks",
        lambda repo: StaticReport([], ["mock-scan"], [], SecretRedactor()),
    )
    _, raw_key = issue_key("success-test")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        events = _ask(
            client, raw_key, {"repo_id": repo_id, "query": "summarize", "mode": "summary"}
        )

    assert events[-1][0] == "result"
    assert "error" not in dict(events)
    telemetry = events[-1][1]["telemetry"]
    assert telemetry["tokens_in"] == 12 and telemetry["tokens_out"] == 6
    assert telemetry["ttft_ms"] is not None


def test_provider_status_code_is_in_sse_error_event(
    quiet_review, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from app.auth import issue_key
    from app.main import app
    from app.repo.static_checks import SecretRedactor, StaticReport

    class FailedGraph:
        async def run(self, *, inputs):
            raise ModelHTTPError(429, "groq:mock", body={"key": "fake-secret"})

    monkeypatch.setattr("app.main.REVIEW_GRAPH", FailedGraph())
    monkeypatch.setattr(
        "app.main.run_static_checks",
        lambda repo: StaticReport([], ["mock-scan"], [], SecretRedactor()),
    )
    _, raw_key = issue_key("status-test")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        events = _ask(
            client, raw_key, {"repo_id": repo_id, "query": "summarize", "mode": "summary"}
        )

    error = dict(events)["error"]
    assert error["status_code"] == 429
    assert error["provider"] == "groq"
    assert "fake-secret" not in str(error)
