import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app import store
from app.auth import AuthContext, authenticate
from app.db import connection
from app.repo.loader import get_repo
from app.repo.overview import load_overview, repository_languages
from app.repo.static_checks import read_cached_report
from app.schemas import (
    ChatMessage,
    SessionCreateRequest,
    SessionListResponse,
    SessionMessagesResponse,
    SessionRepository,
    SessionSummary,
)

router = APIRouter(prefix="/v1/sessions", tags=["sessions"])


def _summary(session: dict[str, object]) -> SessionSummary:
    return SessionSummary(
        id=str(session["id"]),
        repo_id=str(session["repo_id"]),
        title=str(session["title"]),
        created_at=int(session["created_at"]),
        updated_at=int(session["updated_at"]),
        message_count=int(session.get("message_count", 0)),
    )


def _get_owned(session_id: str, key_id: str) -> dict[str, object]:
    try:
        return store.get_session(session_id, key_id)
    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail="Session not found") from error


def _source_available(repo_id: str, key_id: str) -> bool:
    """Use the same validity check as new reviews, including owner and revision checks."""
    if not store.owns_repo(repo_id, key_id):
        return False
    try:
        get_repo(repo_id)
    except (FileNotFoundError, OSError, ValueError):
        return False
    return True


def _cached_repository(repo_id: str, key_id: str) -> SessionRepository | None:
    if not store.owns_repo(repo_id, key_id):
        return None
    try:
        repo = get_repo(repo_id)
    except (FileNotFoundError, OSError, ValueError):
        return None
    report = read_cached_report(repo)
    if report is None:
        return None
    languages = repository_languages(repo)
    overview = load_overview(repo, report.redactor, languages)
    return SessionRepository(
        repo_id=repo.repo_id,
        commit_sha=repo.commit_sha,
        file_count=len(repo.files),
        languages=languages,
        overview=overview,
        static_findings=report.findings,
        scanners_ran=report.scanners_ran,
        scanners_skipped=report.scanners_skipped,
        cache_hit=True,
    )


@router.post(
    "",
    response_model=SessionSummary,
    status_code=201,
    summary="Create a conversation session for a repository the API key owns",
)
def create_session(
    body: SessionCreateRequest,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> SessionSummary:
    try:
        store.require_repo_owner(body.repo_id, auth.key_id)
    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    try:
        session_id = store.create_session(auth.key_id, body.repo_id, body.title)
    except store.SessionLimitError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    return _summary(store.get_session(session_id, auth.key_id))


@router.get(
    "",
    response_model=SessionListResponse,
    summary="List the calling API key's sessions (oldest-expired first)",
)
def list_sessions(auth: Annotated[AuthContext, Depends(authenticate)]) -> SessionListResponse:
    sessions = store.list_sessions(auth.key_id)
    return SessionListResponse(sessions=[_summary(item) for item in sessions])


@router.get(
    "/{session_id}",
    response_model=SessionSummary,
    summary="Retrieve one session owned by the calling API key",
)
def get_session(
    session_id: str,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> SessionSummary:
    return _summary(_get_owned(session_id, auth.key_id))


@router.get(
    "/{session_id}/messages",
    response_model=SessionMessagesResponse,
    summary="Retrieve a session's stored messages (user and final assistant responses)",
)
def get_messages(
    session_id: str,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> SessionMessagesResponse:
    session = _get_owned(session_id, auth.key_id)
    with connection() as conn:
        rows = conn.execute(
            "SELECT role, content, created_at, findings_json, answer_source, question "
            "FROM messages LEFT JOIN answer_findings ON message_id = messages.id "
            "WHERE session_id = ? ORDER BY seq",
            (session_id,),
        ).fetchall()
    repo_id = str(session["repo_id"])
    source_available = _source_available(repo_id, auth.key_id)
    repository = _cached_repository(repo_id, auth.key_id) if source_available else None
    messages: list[ChatMessage] = []
    last_question: str | None = None
    for row in rows:
        if row["role"] == "user":
            last_question = row["content"]
        messages.append(
            ChatMessage(
                role=row["role"], content=row["content"], created_at=row["created_at"],
                findings=json.loads(row["findings_json"] or "[]"),
                answer_source=row["answer_source"] or "code",
                question=row["question"] or (last_question if row["role"] == "assistant" else None),
            )
        )
    return SessionMessagesResponse(
        source_available=source_available,
        scan_available=repository is not None,
        repository=repository,
        session_id=session_id,
        messages=messages,
    )


@router.delete(
    "/{session_id}",
    status_code=204,
    summary="Delete a session owned by the calling API key (messages cascade)",
)
def delete_session(
    session_id: str,
    auth: Annotated[AuthContext, Depends(authenticate)],
) -> None:
    if not store.delete_session(session_id, auth.key_id):
        raise HTTPException(status_code=404, detail="Session not found")
