import io
import zipfile
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.config import get_settings

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "mini_buggy"


def build_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def mini_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in FIXTURE_ROOT.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts:
                archive.write(path, path.relative_to(FIXTURE_ROOT).as_posix())
    return buffer.getvalue()


@pytest.fixture
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("API_KEY_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("REPO_CACHE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("MAX_ZIP_MB", "1")
    monkeypatch.setenv("MAX_REPO_BYTES", "2000000")
    monkeypatch.setenv("OXLINT_ENABLED", "false")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def issued_key(isolated_settings: None) -> str:
    from app.auth import issue_key

    _, raw_key = issue_key("test-key")
    return raw_key


class FakeUsage:
    def __init__(self, requests: int = 1, input_tokens: int = 12, output_tokens: int = 6):
        self.requests = requests
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens


class FakeResult:
    def __init__(self, output: object, measured: bool = True):
        self.output = output
        self.usage = FakeUsage() if measured else None


class FakePlan:
    names = ("fake:model",)

    async def close(self) -> None:
        return None


class FakeAgent:
    """Records every prompt and returns a scripted structured output."""

    def __init__(self, factory, state: dict):
        self.factory = factory
        self.state = state

    async def run(self, prompt: str, usage_limits=None) -> FakeResult:
        self.state["prompts"].append(prompt)
        delay = self.state.get("delay", 0.0)
        if delay:
            import asyncio

            await asyncio.sleep(delay)
        failure = self.state.get("failure")
        if failure is not None:
            raise failure
        return FakeResult(self.factory(), measured=self.state.get("measured", True))


@pytest.fixture
def fake_llm(monkeypatch: pytest.MonkeyPatch):
    """Replace both agent factories with scripted fakes; returns a mutable control state."""
    from app.agents.router import RouteResult
    from app.agents.team import AnalysisResult
    from app.schemas import ReviewMode

    state: dict = {
        "prompts": [],
        "route_mode": ReviewMode.BUGS,
        "answer": "fake specialist answer",
        "findings": [],
        "delay": 0.0,
        "failure": None,
        "measured": True,
    }

    def team_factory(output_type, auth, role, instructions):
        def build():
            return AnalysisResult(answer=state["answer"], findings=list(state["findings"]))

        return FakeAgent(build, state), FakePlan()

    def router_factory(output_type, auth, role, instructions):
        def build():
            return RouteResult(mode=state["route_mode"])

        return FakeAgent(build, state), FakePlan()

    monkeypatch.setattr("app.agents.team.make_agent", team_factory)
    monkeypatch.setattr("app.agents.router.make_agent", router_factory)
    return SimpleNamespace(state=state)


@pytest.fixture
def quiet_review(monkeypatch: pytest.MonkeyPatch, fake_llm):
    """Skip real scanners, ripgrep and provider pre-checks for agent/SSE tests."""
    from app.repo.static_checks import SecretRedactor, StaticReport

    monkeypatch.setattr(
        "app.agents.team.run_static_checks",
        lambda repo: StaticReport([], ["fake-scan"], [], SecretRedactor()),
    )
    monkeypatch.setattr("app.agents.team.search_repo", lambda repo, query: ([], False))
    monkeypatch.setattr("app.main.resolve_model_plan", lambda auth, role: FakePlan())
    return fake_llm


def parse_sse(lines) -> list[tuple[str, dict]]:
    """Parse an SSE byte/text stream into (event, data) tuples."""
    import json

    events: list[tuple[str, dict]] = []
    event_name = "message"
    data_lines: list[str] = []
    for line in lines:
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].strip())
        elif not line and data_lines:
            events.append((event_name, json.loads("\n".join(data_lines))))
            event_name = "message"
            data_lines = []
    if data_lines:
        events.append((event_name, json.loads("\n".join(data_lines))))
    return events
