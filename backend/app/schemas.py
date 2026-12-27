from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReviewMode(StrEnum):
    SUMMARY = "summary"
    BUGS = "bugs"
    SECURITY = "security"
    COMPLEXITY = "complexity"
    QA = "qa"
    FULL_REVIEW = "full_review"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(StrictModel):
    rule: str = ""
    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    evidence_snippet: str
    severity: Severity
    explanation: str
    category: str = "bug"
    big_o_time: str | None = None
    big_o_space: str | None = None
    what: str | None = None
    where: str | None = None
    how: str | None = None
    unified_diff: str | None = None
    # Complexity findings: an explicit confidence level and the assumptions the
    # estimate rests on. Estimates are never presented as proven bounds.
    confidence: str | None = None
    assumptions: str | None = None


class Telemetry(StrictModel):
    latency_ms: int = Field(ge=0)
    # Legacy wire name: time to first response chunk after structured generation.
    ttft_ms: int | None = Field(default=None, ge=0)
    llm_calls: int = Field(ge=0)
    cache_hit: bool
    # None means "not measured"; values are never fabricated.
    tokens_in: int | None = Field(default=None, ge=0)
    tokens_out: int | None = Field(default=None, ge=0)
    model_used: list[str] = Field(default_factory=list)
    filters_applied: list[str] = Field(default_factory=list)
    scanners_ran: list[str] = Field(default_factory=list)
    scanners_skipped: list[str] = Field(default_factory=list)


class RepoIngestResponse(StrictModel):
    repo_id: str
    commit_sha: str
    file_count: int
    languages: list[str]
    overview: str = ""
    static_findings: list[Finding]
    filters_applied: list[str]
    scanners_ran: list[str]
    scanners_skipped: list[str]
    cache_hit: bool
    telemetry: Telemetry


class AskRequest(StrictModel):
    include_tests: bool = False
    repo_id: str | None = Field(default=None, min_length=1, max_length=128)
    session_id: str | None = Field(default=None, min_length=1, max_length=64)
    query: str = Field(min_length=1, max_length=12000)
    mode: ReviewMode | None = None
    depth: Literal["quick", "in_depth"] | None = None

    @model_validator(mode="after")
    def require_repo_or_session(self) -> "AskRequest":
        if not self.repo_id and not self.session_id:
            raise ValueError("repo_id or session_id is required")
        return self


class AskResponse(StrictModel):
    mode: ReviewMode
    answer: str
    findings: list[Finding]
    telemetry: Telemetry
    session_id: str | None = None
    answer_source: Literal["readme", "code"] = "code"


class AgentReviewRequest(StrictModel):
    repository_url: str = Field(
        max_length=300, pattern=r"^https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/?$"
    )
    message: str = Field(min_length=1, max_length=12000, pattern=r"\S")
    mode: ReviewMode | None = None


class AgentReviewResponse(AskResponse):
    repo_id: str
    commit_sha: str


class SessionCreateRequest(StrictModel):
    repo_id: str = Field(min_length=1, max_length=128)
    title: str = Field(default="", max_length=200)


class SessionSummary(StrictModel):
    id: str
    repo_id: str
    title: str
    created_at: int
    updated_at: int
    message_count: int


class SessionListResponse(StrictModel):
    sessions: list[SessionSummary]


class ChatMessage(StrictModel):
    findings: list[Finding] = Field(default_factory=list)
    role: Literal["user", "assistant"]
    content: str
    created_at: int
    answer_source: Literal["readme", "code"] = "code"
    question: str | None = None


class SessionRepository(StrictModel):
    repo_id: str
    commit_sha: str
    file_count: int
    languages: list[str]
    overview: str = ""
    static_findings: list[Finding]
    scanners_ran: list[str]
    scanners_skipped: list[str]
    cache_hit: bool = True


class SessionMessagesResponse(StrictModel):
    source_available: bool = True
    scan_available: bool = False
    repository: SessionRepository | None = None
    session_id: str
    messages: list[ChatMessage]
