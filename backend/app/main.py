import asyncio
import json
import logging
import os
import subprocess
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import aclosing, suppress
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic_ai.exceptions import (
    FallbackExceptionGroup,
    ModelConnectionError,
    ModelHTTPError,
    ModelRequestTimeout,
)
from sse_starlette import EventSourceResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app import store
from app.agents.models import resolve_model_plan
from app.agents.team import REVIEW_GRAPH, HistoryEntry, ReviewInput
from app.auth import (
    GUEST_COOKIE,
    AuthContext,
    authenticate,
    guest_cookie_secure,
    guest_origin_allowed,
    issue_guest_key,
    verify_and_record,
)
from app.config import get_settings
from app.repo.loader import (
    IngestedRepo,
    get_repo,
    ingest_git_url,
    ingest_zip,
    release_repo,
    retain_repo,
)
from app.repo.overview import load_overview, repository_languages
from app.repo.static_checks import run_static_checks, scanner_availability
from app.schemas import (
    AgentReviewRequest,
    AgentReviewResponse,
    AskRequest,
    RepoIngestResponse,
    Telemetry,
)
from app.sessions import router as sessions_router

logger = logging.getLogger("code_review_team")
app = FastAPI(
    title="Code Review Team API",
    version="2.0.0",
    description=(
        "Read-only, evidence-grounded code review API with persistent repository "
        "ownership and conversation sessions. Sessions and repositories are isolated "
        "per API key; key management is CLI-only (scripts/create_api_key.py)."
    ),
)


class WorkLimit:
    """One VM worker. Hold capacity before multipart parsing through the last SSE byte."""

    def __init__(self, app: ASGIApp):
        self.app = app
        self.slot = threading.Lock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if (
            scope["type"] != "http"
            or scope["method"] != "POST"
            or scope["path"].rstrip("/") not in {
                "/v1/repos/ingest", "/v1/agent/ask", "/v1/agent/review"
            }
        ):
            return await self.app(scope, receive, send)
        if not self.slot.acquire(blocking=False):
            response = JSONResponse(
                {"detail": "Review server busy. Retry in 5 seconds."},
                status_code=503,
                headers={"Retry-After": "5"},
            )
            return await response(scope, receive, send)
        try:
            await self.app(scope, receive, send)
        finally:
            retained = scope.get("state", {}).pop("retained_repo", None)
            if retained:
                release_repo(retained)
            self.slot.release()


settings = get_settings()
app.add_middleware(WorkLimit)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "X-Local-UI", "X-Provider-Key", "X-Provider"],
)
app.include_router(sessions_router)


@app.get("/v1/health")
async def health() -> dict[str, str]:
    """Liveness probe: the process is up and serving."""
    return {"status": "ok"}


@app.post("/v1/guest/session")
def guest_session(request: Request) -> JSONResponse:
    """Issue or reuse a browser-scoped guest identity cookie when guest access is enabled."""
    settings = get_settings()
    if not settings.enable_guest_access:
        raise HTTPException(status_code=404, detail="Guest access is disabled")
    if not guest_origin_allowed(request):
        raise HTTPException(status_code=403, detail="Cross-site guest request rejected")
    token = request.cookies.get(GUEST_COOKIE)
    if token:
        try:
            verify_and_record(token, request.url.path, guest_only=True)
        except HTTPException as error:
            if error.status_code != 401:
                raise
        else:
            return JSONResponse({"guest": True})
    _, raw_key = issue_guest_key()
    response = JSONResponse({"guest": True})
    response.set_cookie(
        GUEST_COOKIE,
        raw_key,
        httponly=True,
        samesite="lax",
        secure=guest_cookie_secure(request),
        path="/",
    )
    return response


@app.get("/v1/ready")
async def ready() -> dict[str, object]:
    """Readiness probe: database writable, repo cache present, tool availability."""
    checks: dict[str, object] = {"revision": os.environ.get("CRT_REVISION", "local")}
    try:
        with store.connection() as conn:
            conn.execute("SELECT 1").fetchone()
        checks["database"] = "ok"
    except Exception as error:  # noqa: BLE001 - readiness must never crash
        checks["database"] = f"unavailable ({type(error).__name__})"
    cache_root = get_settings().repo_cache_dir
    try:
        cache_root.mkdir(parents=True, exist_ok=True)
        checks["repo_cache"] = "ok"
    except OSError as error:
        checks["repo_cache"] = f"unavailable ({type(error).__name__})"
    checks["scanners"] = scanner_availability()
    checks["ai_review"] = {
        "secret_scanner": checks["scanners"]["gitleaks"],
        "server_key_configured": any(
            key and key.get_secret_value().strip()
            for key in (settings.gemini_api_key, settings.groq_api_key, settings.openrouter_api_key)
        ),
        "provider_verified": False,
    }
    healthy = checks["database"] == "ok" and checks["repo_cache"] == "ok"
    if not healthy:
        raise HTTPException(status_code=503, detail=checks)
    return {"status": "ready", **checks}


@app.post("/v1/repos/ingest", response_model=RepoIngestResponse)
async def ingest_repository(
    auth: Annotated[AuthContext, Depends(authenticate)],
    file: Annotated[UploadFile | None, File()] = None,
    url: Annotated[str | None, Form()] = None,
    rescan: Annotated[bool, Form()] = False,
) -> RepoIngestResponse:
    started = time.perf_counter()
    if (file is None) == (url is None):
        raise HTTPException(status_code=422, detail="Provide exactly one of file or url")
    try:
        if file is not None:
            try:
                repo = await asyncio.to_thread(ingest_zip, file.file, file.filename)
            finally:
                await file.close()
        else:
            repo = await asyncio.to_thread(ingest_git_url, url or "")
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except subprocess.TimeoutExpired as error:
        raise HTTPException(status_code=504, detail="Repository clone timed out") from error
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Required system tool is unavailable",
        ) from error
    ingested_ms = int((time.perf_counter() - started) * 1000)
    # Content deduplication may share a repo id across users; ownership is per key.
    store.record_repo_owner(repo.repo_id, auth.key_id)
    if rescan:
        (repo.root.parent / "static_report.json").unlink(missing_ok=True)
    report = await asyncio.to_thread(run_static_checks, repo)
    scanned_ms = int((time.perf_counter() - started) * 1000)
    languages = repository_languages(repo)
    overview = await asyncio.to_thread(load_overview, repo, report.redactor, languages)
    logger.info(
        "ingest timing: ingest_ms=%s scan_ms=%s overview_ms=%s cache_hit=%s",
        ingested_ms,
        scanned_ms - ingested_ms,
        int((time.perf_counter() - started) * 1000) - scanned_ms,
        repo.cache_hit or report.cache_hit,
    )
    telemetry = Telemetry(
        latency_ms=int((time.perf_counter() - started) * 1000),
        llm_calls=0,
        cache_hit=repo.cache_hit or report.cache_hit,
        filters_applied=list(repo.filters_applied),
        scanners_ran=report.scanners_ran,
        scanners_skipped=report.scanners_skipped,
    )
    return RepoIngestResponse(
        repo_id=repo.repo_id,
        commit_sha=repo.commit_sha,
        file_count=len(repo.files),
        languages=languages,
        overview=overview,
        static_findings=report.findings,
        filters_applied=list(repo.filters_applied),
        scanners_ran=report.scanners_ran,
        scanners_skipped=report.scanners_skipped,
        cache_hit=telemetry.cache_hit,
        telemetry=telemetry,
    )


def _event(event_type: str, data: dict[str, object]) -> dict[str, str]:
    return {"event": event_type, "data": json.dumps(data, separators=(",", ":"))}


def _rate_limit_headers(error: ModelHTTPError) -> dict[str, str]:
    headers = getattr(error, "headers", None)
    if headers is None:
        return {}
    wanted = {
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
    }
    return {key: str(value) for key, value in headers.items() if key.lower() in wanted}


def _provider_name(auth: AuthContext, model_name: str | None = None) -> str:
    if auth.provider:
        return auth.provider
    prefix = (model_name or "").partition(":")[0]
    return prefix if prefix in {"gemini", "groq", "openrouter"} else "server-configured"


def _fallback_http_errors(error: BaseException) -> list[ModelHTTPError]:
    if isinstance(error, ModelHTTPError):
        return [error]
    if isinstance(error, BaseExceptionGroup):
        return [
            model_error
            for nested in error.exceptions
            for model_error in _fallback_http_errors(nested)
        ]
    return []


def _error_telemetry(started: float, repo: IngestedRepo, llm_calls: int = 0) -> dict[str, object]:
    return Telemetry(
        latency_ms=int((time.perf_counter() - started) * 1000),
        llm_calls=llm_calls,
        cache_hit=repo.cache_hit,
        filters_applied=list(repo.filters_applied),
        scanners_skipped=["review incomplete"],
    ).model_dump(mode="json")


async def _stream_review(
    repo: IngestedRepo,
    body: AskRequest,
    auth: AuthContext,
    started: float,
    is_disconnected: Callable[[], Awaitable[bool]],
    history: list[HistoryEntry],
    timeout_seconds: float,
    session_updated_at: int | None = None,
) -> AsyncIterator[dict[str, str]]:
    """Yield SSE events. WorkLimit owns the repository until the response closes."""
    events: asyncio.Queue[tuple[str, dict[str, object]]] = asyncio.Queue()
    llm_calls_started = 0

    async def emit(event_type: str, data: dict[str, object]) -> None:
        nonlocal llm_calls_started
        if event_type == "metric" and data.get("llm_call"):
            llm_calls_started += 1
        await events.put((event_type, data))

    task = asyncio.create_task(
        REVIEW_GRAPH.run(
            inputs=ReviewInput(
                repo=repo,
                request=body,
                auth=auth,
                started_at=started,
                cache_hit=repo.cache_hit,
                emit=emit,
                history=history,
                session_updated_at=session_updated_at,
            )
        )
    )
    first_chunk_ms: int | None = None
    try:
        yield _event("step", {"name": "accepted"})
        async with asyncio.timeout(timeout_seconds):
            while not task.done() or not events.empty():
                if await is_disconnected():
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
                    return
                try:
                    event_type, data = await asyncio.wait_for(events.get(), timeout=0.5)
                    if event_type == "metric":
                        continue
                    yield _event(event_type, data)
                except TimeoutError:
                    continue
            result = await task
        answer = result.answer
        for offset in range(0, len(answer), 64):
            if await is_disconnected():
                return
            if first_chunk_ms is None:
                first_chunk_ms = int((time.perf_counter() - started) * 1000)
            yield _event("token", {"text": answer[offset : offset + 64]})
        telemetry = result.telemetry.model_copy(
            update={
                "ttft_ms": first_chunk_ms,
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }
        )
        result = result.model_copy(update={"telemetry": telemetry})
        yield _event("result", result.model_dump(mode="json"))
    except TimeoutError:
        if not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        yield _event(
            "error",
            {
                "detail": f"Review exceeded the {int(timeout_seconds)} second request timeout",
                "status_code": 504,
                "provider": _provider_name(auth),
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except ModelHTTPError as error:
        headers = _rate_limit_headers(error)
        logger.warning(
            "Model request failed: status=%s rate_limit_headers=%s",
            error.status_code,
            headers,
        )
        yield _event(
            "error",
            {
                "detail": "Provider request failed",
                "status_code": error.status_code,
                "provider": _provider_name(auth, error.model_name),
                "rate_limit_headers": headers,
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except FallbackExceptionGroup as error:
        failures = _fallback_http_errors(error)
        logger.warning(
            "Model retries exhausted: %s",
            [(type(e).__name__, getattr(e, "status_code", None)) for e in error.exceptions],
        )
        last_failure = failures[-1] if failures else None
        yield _event(
            "error",
            {
                "detail": "All configured provider models failed.",
                "status_code": last_failure.status_code if last_failure else 503,
                "provider": _provider_name(auth, last_failure.model_name if last_failure else None),
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except (ModelConnectionError, ModelRequestTimeout):
        yield _event(
            "error",
            {
                "detail": "The provider could not complete the request. Try again shortly.",
                "status_code": 503,
                "provider": _provider_name(auth),
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except store.SessionExpiredError:
        yield _event(
            "error",
            {
                "detail": "Session expired. Start a new conversation.",
                "status_code": 404,
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except ValueError as error:
        message = str(error)
        if message not in {
            "AI review requires a successful Gitleaks scan. Check skipped checks.",
            "No LLM provider key is configured; set a server key or use BYOK headers",
            "BYOK provider and key must be supplied together",
        }:
            message = (
                "Review input could not be processed. Check the provider settings and try again."
            )
        yield _event(
            "error",
            {
                "detail": message,
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    except asyncio.CancelledError:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        raise
    except Exception as error:  # noqa: BLE001 - generic failures become a clean error event
        logger.error("Review stream failed: %s", type(error).__name__)
        yield _event(
            "error",
            {
                "detail": "Internal review failure",
                "telemetry": _error_telemetry(started, repo, llm_calls_started),
            },
        )
    finally:
        if not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


@app.post("/v1/agent/ask")
async def ask_agent(
    body: AskRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> EventSourceResponse:
    repo, history, session_updated_at = await _prepare_review(body, request, auth)
    return EventSourceResponse(
        _stream_review(
            repo, body, auth, time.perf_counter(), request.is_disconnected, history,
            get_settings().review_timeout_seconds, session_updated_at,
        ),
        ping=15,
        send_timeout=30,
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _prepare_review(
    body: AskRequest, request: Request, auth: AuthContext
) -> tuple[IngestedRepo, list[HistoryEntry], int | None]:
    started = time.perf_counter()
    session_updated_at: int | None = None
    if body.session_id:
        try:
            session = store.get_session(body.session_id, auth.key_id)
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail="Session not found") from error
        if body.repo_id and body.repo_id != session["repo_id"]:
            raise HTTPException(
                status_code=422,
                detail="repo_id does not match the session's repository",
            )
        repo_id = str(session["repo_id"])
        session_updated_at = int(session["updated_at"])
    else:
        repo_id = body.repo_id or ""
    try:
        store.require_repo_owner(repo_id, auth.key_id)
    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    try:
        repo = get_repo(repo_id)
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="Source expired. Analyze the URL or ZIP again, then reopen this session.",
        ) from error
    history: list[HistoryEntry] = []
    if body.session_id:
        try:
            history = store.get_history(body.session_id, auth.key_id)
        except FileNotFoundError as error:
            raise HTTPException(status_code=404, detail="Session not found") from error
    retain_repo(repo.repo_id)
    request.state.retained_repo = repo.repo_id
    try:
        plan = resolve_model_plan(auth, "router")
        await plan.close()
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail={
                "message": str(error),
                "telemetry": _error_telemetry(started, repo),
            },
        ) from error

    return repo, history, session_updated_at


@app.post("/v1/agent/review", response_model=AgentReviewResponse)
async def review_repository(
    body: AgentReviewRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> AgentReviewResponse:
    """Review a public GitHub repository in one JSON request, without an SSE client."""
    started = time.perf_counter()
    scan = await ingest_repository(auth, url=body.repository_url)
    question = AskRequest(repo_id=scan.repo_id, query=body.message, mode=body.mode)
    repo, history, session_updated_at = await _prepare_review(question, request, auth)
    events = _stream_review(
        repo, question, auth, started, request.is_disconnected, history,
        get_settings().review_timeout_seconds, session_updated_at,
    )
    async with aclosing(events):
        async for event in events:
            if event["event"] == "result":
                return AgentReviewResponse(
                    **json.loads(event["data"]), repo_id=repo.repo_id, commit_sha=repo.commit_sha
                )
            if event["event"] == "error":
                failure = json.loads(event["data"])
                code = failure.get("status_code")
                # A provider credential rejection is upstream, not a class key failure.
                raise HTTPException(
                    status_code=code if code in {429, 503, 504} else 502,
                    detail=failure["detail"],
                )
    raise HTTPException(status_code=503, detail="Review interrupted. Retry later.")
