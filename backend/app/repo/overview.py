"""Local, bounded repository overview generation from documentation and metadata.

Repository content is untrusted data. Everything returned here is plain prose, redacted
with the scan redactor, and capped to a short factual summary without model calls.
"""

import re
from collections import Counter
from pathlib import Path

from app.repo.indexer import detect_language
from app.repo.loader import IngestedRepo
from app.repo.static_checks import SecretRedactor

README_NAMES = frozenset({"readme.md", "readme.markdown", "readme.rst", "readme.txt", "readme"})
MAX_README_BYTES = 40_000
MAX_OVERVIEW_WORDS = 145
MIN_OVERVIEW_WORDS = 80
MAX_CACHED_CHARS = 2_500

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_FENCE = re.compile(r"^\s*(?:`{3,}|~{3,})")
_HEADING = re.compile(r"^\s*#{1,6}\s+(.*)$")
_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_RULE = re.compile(r"^\s*(?:[-*_]\s*){3,}$")
_LIST_BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_BADGE_REF = re.compile(r"^\s*\[[^\]]+\]:\s*\S*(?:shields\.io|badgen\.net|badge\.svg)", re.I)
_TAG = re.compile(r"<[^>]+>")
_COMMAND = re.compile(
    r"(?i)(^\s*[\$>]|\b(?:pip3?|npm|npx|yarn|pnpm|uv|poetry|cargo|go|dotnet|docker|"
    r"git clone|curl|wget|make|apt-get|brew|choco|conda)\s+"
    r"(?:install|run|build|test|clone|compose|add|create|ci|up|exec|start|get)\b)"
)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_WORD = re.compile(r"\b[\w'-]+\b")
_PY_DESCRIPTION = re.compile(r"(?m)^\s*description\s*=\s*[\"']([^\"']{10,300})[\"']")
_JSON_DESCRIPTION = re.compile(r"\"description\"\s*:\s*\"([^\"]{10,300})\"")
_ENTRY_POINTS = frozenset({
    "main.py", "app.py", "server.py", "cli.py", "manage.py", "wsgi.py", "asgi.py",
    "index.ts", "index.js", "main.ts", "main.tsx", "app.tsx",
})


def _readme_paths(repo: IngestedRepo) -> list[str]:
    candidates = [
        relative for relative in repo.files
        if Path(relative).name.lower() in README_NAMES
    ]
    candidates.sort(key=lambda path: (path.count("/"), len(path), path))
    return candidates


def _read_bounded(repo: IngestedRepo, relative: str) -> str | None:
    root = repo.root.resolve()
    path = (repo.root / relative).resolve()
    if relative not in repo.files or not path.is_relative_to(root) or not path.is_file():
        return None
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_README_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _clean_line(line: str) -> str:
    line = _IMAGE.sub(" ", line)
    line = _LINK.sub(lambda m: m.group(1), line)
    line = line.replace("`", "").replace("**", "").replace("__", "").replace("~~", "")
    line = _TAG.sub(" ", line)
    return " ".join(line.split())


def _is_prose(line: str) -> bool:
    if len(line) < 45 or len(_WORD.findall(line)) < 7:
        return False
    letters = sum(char.isalpha() for char in line)
    if letters / max(1, len(line)) < 0.55 or line.count("http") > 1:
        return False
    if _COMMAND.search(line):
        return False
    if line.startswith(("+ ", "- diff", "@")):
        return False
    return True


def _readme_paragraphs(text: str) -> list[str]:
    text = _HTML_COMMENT.sub(" ", text)
    lines = text.splitlines()
    clean: list[str] = []
    fenced = False
    for raw in lines:
        if _FENCE.match(raw):
            fenced = not fenced
            continue
        if fenced or _TABLE_ROW.match(raw) or _RULE.match(raw) or _BADGE_REF.match(raw):
            continue
        if _IMAGE.search(raw) and (
            "shields.io" in raw.lower() or "badge" in raw.lower() or _LINK.search(raw)
        ):
            continue
        if raw.count("](") >= 2:
            continue  # navigation / badge rows
        heading = _HEADING.match(raw)
        if heading:
            continue  # never expose raw Markdown headings as description
        line = _clean_line(_LIST_BULLET.sub("", _HEADING.sub(r"\1", raw)))
        if _is_prose(line):
            clean.append(line)
    return clean


def _trim_words(text: str, limit: int) -> str:
    words = text.split()
    if len(words) <= limit:
        return text
    trimmed = " ".join(words[:limit])
    sentences = _SENTENCE_END.split(trimmed)
    if len(sentences) > 1 and len(" ".join(sentences[:-1]).split()) >= max(40, limit // 2):
        return " ".join(sentences[:-1])
    return trimmed.rstrip(",;:") + "."


def _from_readme(text: str) -> str:
    paragraphs: list[str] = []
    count = 0
    for paragraph in _readme_paragraphs(text):
        words = len(paragraph.split())
        if count >= MIN_OVERVIEW_WORDS and count + words > MAX_OVERVIEW_WORDS:
            break
        if count + words > MAX_OVERVIEW_WORDS + 20:
            paragraph = _trim_words(paragraph, max(20, MAX_OVERVIEW_WORDS - count))
            paragraphs.append(paragraph)
            break
        paragraphs.append(paragraph)
        count += words
        if count >= MAX_OVERVIEW_WORDS:
            break
    return " ".join(paragraphs)


def _metadata_description(repo: IngestedRepo) -> str | None:
    for relative, pattern in (
        ("pyproject.toml", _PY_DESCRIPTION),
        ("package.json", _JSON_DESCRIPTION),
        ("Cargo.toml", _PY_DESCRIPTION),
    ):
        if relative not in repo.files:
            continue
        text = _read_bounded(repo, relative)
        if not text:
            continue
        match = pattern.search(text)
        if match:
            return " ".join(match.group(1).split())
    return None


def _from_metadata(repo: IngestedRepo, languages: list[str]) -> str:
    parts = []
    counts = Counter(language for language in languages if language)
    lang_text = ", ".join(
        f"{name} ({count})" for name, count in counts.most_common(4)
    ) or "unclassified source files"
    parts.append(
        f"This repository contains {len(repo.files)} indexed files across {lang_text}."
    )
    description = _metadata_description(repo)
    if description:
        parts.append(f"Project metadata describes it as: {description.rstrip('.')}.")
    top_level = sorted({
        relative.split("/", 1)[0] for relative in repo.files
    })[:8]
    if top_level:
        parts.append("Top-level entries include " + ", ".join(top_level) + ".")
    entrypoints = [
        relative for relative in repo.files
        if Path(relative).name.lower() in _ENTRY_POINTS
    ][:4]
    if entrypoints:
        parts.append("Entry points include " + ", ".join(entrypoints) + ".")
    if any(relative.startswith(".github/workflows/") for relative in repo.files):
        parts.append("GitHub Actions workflow files are present.")
    if not _readme_paths(repo):
        parts.append("No root README documentation was available for this repository.")
    return " ".join(parts)


def build_overview(
    repo: IngestedRepo, redactor: SecretRedactor, languages: list[str]
) -> str:
    """Build a short, factual overview without any external model call."""
    for relative in _readme_paths(repo):
        text = _read_bounded(repo, relative)
        if text is None:
            continue
        overview = _from_readme(text)
        if len(_WORD.findall(overview)) >= 30:
            return redactor.redact(overview)[:MAX_CACHED_CHARS]
    return redactor.redact(_from_metadata(repo, languages))[:MAX_CACHED_CHARS]


def load_overview(
    repo: IngestedRepo, redactor: SecretRedactor, languages: list[str]
) -> str:
    """Reuse the cached overview when available, always re-applying redaction."""
    path = repo.root.parent / "overview.txt"
    try:
        if path.is_file():
            cached = path.read_text(encoding="utf-8", errors="replace").strip()
            if cached and len(cached) <= MAX_CACHED_CHARS:
                return redactor.redact(cached)
    except OSError:
        pass
    overview = build_overview(repo, redactor, languages)
    try:
        path.write_text(overview, encoding="utf-8")
    except OSError:
        pass
    return overview


def repository_languages(repo: IngestedRepo) -> list[str]:
    return sorted(
        language for language in (detect_language(relative) for relative in repo.files)
        if language is not None
    )
