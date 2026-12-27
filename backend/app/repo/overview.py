"""Local, bounded repository overview generation from documentation and metadata.

Repository content is untrusted data. Everything returned here is plain prose, redacted
with the scan redactor, and capped to a short factual summary without model calls.
"""

import hashlib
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
_MIN_README_WORDS = 25
MAX_CACHED_CHARS = 2_500
_OVERVIEW_VERSION = "2"
_CACHE_FINGERPRINT = "overview.hash"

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
_SKIP_HEADINGS = re.compile(
    r"(?i)\b(?:install(?:ation|ing)?|setup|set\s*up|getting\s+started|quick\s*start|"
    r"prerequisit\w*|requirement\w*|deploy\w*|configur\w*|settings|environment\s+variables?|"
    r"authenticat\w*|auth|log\s*in|api\s+keys?|credentials?|usage|running|run\s+locally|"
    r"local\s+installation|development|contribut\w*|license|licence|changelog|"
    r"acknowledg\w*|screenshots?|limits?\s+and\s+safety|verifying|verification|"
    r"testing|tests?|class\s+integration|deployment\s+and\s+scanner\s+boundaries)\b"
)
_PRIORITY_HEADINGS = re.compile(
    r"(?i)\b(?:about|overview|description|purpose|summary|introduction|features|"
    r"what\s+it\s+does|key\s+features|capabilities|highlights|project\s+description)\b"
)
_INSTRUCTION_START = re.compile(
    r"(?i)^(?:install|setup|set\s+up|run|start|open|press|copy|create|configure|"
    r"set|provide|enter|choose|select|build|submit|ensure|make\s+sure|add|clone|"
    r"download|sign\s+in|log\s+in|restart|stop|keep|never|store|publish|restrict|"
    r"record|use|in\s+another\s+terminal|on\s+the\s+vm|for\s+local|step\s+\d+)\b"
)
_INSTRUCTION_PHRASE = re.compile(
    r"(?i)\b(?:you (?:can|should|must|need\s+to)|in\s+order\s+to|make\s+sure\s+to|"
    r"is\s+shown\s+once|store\s+it\s+as|keep\s+[.`\w-]+\s+private|enter\s+the\s+service|"
    r"copy-item|press\s+ctrl|open\s+http|localhost:\d+|if\s+necessary|"
    r"never\s+overwrite|requires?\s+(?:a\s+)?(?:service|api|provider)\s+key|"
    r"run\s+checks\s+again|set\s+`[a-z_]+`|from\s+the\s+repository\s+root)\b"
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
    if _COMMAND.search(line) or _INSTRUCTION_START.search(line) or _INSTRUCTION_PHRASE.search(line):
        return False
    if line.startswith(("+ ", "- diff", "@")):
        return False
    return True


def _readme_paragraphs(text: str) -> list[tuple[int, str]]:
    """Yield (priority, prose) for description and feature sections only.

    Headings define section boundaries: a skipped section hides its content and
    subsections until the next heading of equal or higher level.
    """
    text = _HTML_COMMENT.sub(" ", text)
    clean: list[tuple[int, str]] = []
    fenced = False
    skip_level: int | None = None
    priority = 0  # leading description, before any heading
    for raw in text.splitlines():
        heading = _HEADING.match(raw)
        if heading:
            stripped = raw.strip()
            level = len(stripped) - len(stripped.lstrip("#"))
            title = _clean_line(heading.group(1))
            if _SKIP_HEADINGS.search(title):
                skip_level = level
                continue
            if skip_level is not None and level <= skip_level:
                skip_level = None
            priority = 0 if level == 1 or _PRIORITY_HEADINGS.search(title) else 1
            continue  # never expose raw Markdown headings as description
        if _FENCE.match(raw):
            if skip_level is None:
                fenced = not fenced
            continue
        if skip_level is not None:
            continue
        if fenced or _TABLE_ROW.match(raw) or _RULE.match(raw) or _BADGE_REF.match(raw):
            continue
        if _IMAGE.search(raw) and (
            "shields.io" in raw.lower() or "badge" in raw.lower() or _LINK.search(raw)
        ):
            continue
        if raw.count("](") >= 2:
            continue  # navigation / badge rows
        line = _clean_line(_LIST_BULLET.sub("", raw))
        if _is_prose(line):
            clean.append((priority, line))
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


def _join_prose(paragraphs: list[str]) -> str:
    result: list[str] = []
    count = 0
    for paragraph in paragraphs:
        words = len(paragraph.split())
        if count >= MIN_OVERVIEW_WORDS and count + words > MAX_OVERVIEW_WORDS:
            break
        if count + words > MAX_OVERVIEW_WORDS + 20:
            result.append(_trim_words(paragraph, max(20, MAX_OVERVIEW_WORDS - count)))
            break
        result.append(paragraph)
        count += words
        if count >= MAX_OVERVIEW_WORDS:
            break
    return " ".join(result)


def _from_readme(text: str) -> str:
    primary, secondary = [], []
    for priority, line in _readme_paragraphs(text):
        (primary if priority == 0 else secondary).append(line)
    # Prefer a short, accurate description over operational filler from later sections.
    overview = _join_prose(primary)
    if len(_WORD.findall(overview)) >= _MIN_README_WORDS:
        return overview
    combined = _join_prose(primary + secondary)
    return combined or overview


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
        if len(_WORD.findall(overview)) >= _MIN_README_WORDS:
            return redactor.redact(overview)[:MAX_CACHED_CHARS]
    return redactor.redact(_from_metadata(repo, languages))[:MAX_CACHED_CHARS]


_OVERVIEW_SOURCES = ("pyproject.toml", "package.json", "Cargo.toml")


def _overview_fingerprint(repo: IngestedRepo) -> str:
    """Fingerprint the generator version and bounded overview sources for cache invalidation."""
    parts = [_OVERVIEW_VERSION, *repo.files]
    for relative in (*_readme_paths(repo), *_OVERVIEW_SOURCES):
        text = _read_bounded(repo, relative)
        if text is not None:
            parts.extend((relative, text))
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def load_overview(
    repo: IngestedRepo, redactor: SecretRedactor, languages: list[str]
) -> str:
    """Reuse the cached overview only when its source fingerprint still matches."""
    directory = repo.root.parent
    path = directory / "overview.txt"
    stamp = directory / _CACHE_FINGERPRINT
    fingerprint = _overview_fingerprint(repo)
    try:
        if stamp.read_text(encoding="utf-8").strip() == fingerprint and path.is_file():
            cached = path.read_text(encoding="utf-8", errors="replace").strip()
            if cached and len(cached) <= MAX_CACHED_CHARS:
                return redactor.redact(cached)
    except OSError:
        pass
    overview = build_overview(repo, redactor, languages)
    try:
        path.write_text(overview, encoding="utf-8")
        stamp.write_text(fingerprint, encoding="utf-8")
    except OSError:
        pass
    return overview


def repository_languages(repo: IngestedRepo) -> list[str]:
    return sorted(
        language for language in (detect_language(relative) for relative in repo.files)
        if language is not None
    )
