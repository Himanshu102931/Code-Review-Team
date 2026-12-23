from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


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


class Telemetry(StrictModel):
    latency_ms: int = Field(ge=0)
    ttft_ms: int | None = Field(default=None, ge=0)
    llm_calls: int = Field(ge=0)
    cache_hit: bool
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    model_used: list[str] = Field(default_factory=list)
    filters_applied: list[str] = Field(default_factory=list)
    scanners_ran: list[str] = Field(default_factory=list)
    scanners_skipped: list[str] = Field(default_factory=list)


class RepoIngestResponse(StrictModel):
    repo_id: str
    commit_sha: str
    file_count: int
    languages: list[str]
    static_findings: list[Finding]
    filters_applied: list[str]
    scanners_ran: list[str]
    scanners_skipped: list[str]
    cache_hit: bool
    telemetry: Telemetry


class AskRequest(StrictModel):
    repo_id: str = Field(min_length=1, max_length=128)
    query: str = Field(min_length=1, max_length=12000)
    mode: ReviewMode | None = None


class AskResponse(StrictModel):
    mode: ReviewMode
    answer: str
    findings: list[Finding]
    telemetry: Telemetry
