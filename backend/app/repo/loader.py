import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO
from urllib.parse import urlparse

from app.config import get_settings

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".cache",
    ".next",
    ".nuxt",
    ".venv",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "out",
    "target",
    "vendor",
}
IGNORED_FILES = {
    "bun.lock",
    "cargo.lock",
    "composer.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
}
SELECTION_REVISION = 2
EXTENSIONLESS_CONFIG_FILES = {"caddyfile", "dockerfile", "makefile", "procfile"}
SOURCE_SUFFIXES = {
    ".c",
    ".cc",
    ".cjs",
    ".cpp",
    ".cs",
    ".css",
    ".cts",
    ".go",
    ".h",
    ".hpp",
    ".html",
    ".java",
    ".js",
    ".jsx",
    ".json",
    ".kt",
    ".md",
    ".mdx",
    ".mjs",
    ".mts",
    ".php",
    ".py",
    ".rb",
    ".rst",
    ".rs",
    ".scala",
    ".sh",
    ".sql",
    ".swift",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".vue",
    ".xml",
    ".yaml",
    ".yml",
}
_ACTIVE_REPOS: dict[str, int] = {}
_ACTIVE_REPOS_LOCK = threading.Lock()


@dataclass(frozen=True)
class IngestedRepo:
    repo_id: str
    commit_sha: str
    root: Path
    files: tuple[str, ...]
    filters_applied: tuple[str, ...]
    cache_hit: bool


def _selected(relative: Path) -> bool:
    if any(part.lower() in IGNORED_DIRS for part in relative.parts):
        return False
    name = relative.name.lower()
    return (
        (relative.suffix.lower() in SOURCE_SUFFIXES or name in EXTENSIONLESS_CONFIG_FILES)
        and name not in IGNORED_FILES
        and ".min." not in name
        and not name.endswith(".min.js")
        and not name.endswith(".min.css")
    )


def _bounded_files(source_root: Path) -> list[tuple[Path, Path]]:
    settings = get_settings()
    root = source_root.resolve(strict=True)
    selected: list[tuple[Path, Path]] = []
    total_bytes = 0
    for current, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        selected_directories = []
        for name in directories:
            directory = current_path / name
            if directory.is_symlink():
                raise ValueError(f"Repository contains a symlink: {directory.relative_to(root)}")
            if name.lower() not in IGNORED_DIRS:
                selected_directories.append(name)
        directories[:] = sorted(selected_directories)
        for filename in filenames:
            source = current_path / filename
            relative = source.relative_to(root)
            if source.is_symlink():
                raise ValueError(f"Repository contains a symlink: {relative.as_posix()}")
            if not _selected(relative):
                continue
            resolved = source.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError(f"Repository path escapes its root: {relative.as_posix()}")
            size = resolved.stat().st_size
            if size > settings.max_file_bytes:
                raise ValueError("Source file exceeds the configured per-file limit")
            total_bytes += size
            if len(selected) >= settings.max_source_files:
                raise ValueError(f"Repository exceeds {settings.max_source_files} source files")
            if total_bytes > settings.max_repo_bytes:
                raise ValueError("Repository exceeds the configured source byte limit")
            selected.append((resolved, relative))
    return selected


def _disk_bytes(directory: Path) -> int:
    size = 0
    for path in directory.rglob("*"):
        try:
            if not path.is_symlink() and path.is_file():
                size += path.stat().st_size
        except FileNotFoundError:
            continue  # Git can rename files while a clone is being measured.
    return size


def reserve_cache(current: Path, incoming: int = 0) -> None:
    """Count live and temporary entries, but evict only inactive complete repositories."""
    settings = get_settings()
    with _ACTIVE_REPOS_LOCK:
        entries = sorted(settings.repo_cache_dir.iterdir(), key=lambda p: p.stat().st_mtime)
        total = incoming
        evictable = []
        for path in entries:
            if path.is_symlink():
                continue
            size = _disk_bytes(path) if path.is_dir() else path.stat().st_size
            total += size
            if (
                path != current
                and path.name not in _ACTIVE_REPOS
                and (path / "manifest.json").is_file()
                and not path.name.startswith(".")
            ):
                evictable.append((path, size))
        excess = total - settings.cache_max_bytes
        if excess > sum(size for _, size in evictable):
            raise ValueError("Repository cache is full. Retry later or submit a smaller project.")
        for path, size in evictable:
            if excess <= 0:
                break
            shutil.rmtree(path)
            excess -= size


def _cache_source(
    source_root: Path, content_key: str, commit_sha: str, filters: tuple[str, ...]
) -> IngestedRepo:
    settings = get_settings()
    cache_root = settings.repo_cache_dir.resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    repo_id = hashlib.sha256(content_key.encode()).hexdigest()[:24]
    destination = cache_root / repo_id
    manifest = destination / "manifest.json"
    if manifest.is_file():
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if data.get("selection_revision") == SELECTION_REVISION:
            reserve_cache(destination)
            os.utime(destination, None)
            return IngestedRepo(
                repo_id,
                commit_sha,
                destination / "source",
                tuple(data["files"]),
                tuple(data.get("filters_applied", filters)),
                True,
            )
    # Build and validate the replacement before touching any existing cache entry.
    files = _bounded_files(source_root)
    if not files:
        raise ValueError("Repository contains no supported source or documentation files")
    relative_paths = [relative.as_posix() for _, relative in files]
    manifest_text = json.dumps(
        {
            "selection_revision": SELECTION_REVISION,
            "commit_sha": commit_sha,
            "files": relative_paths,
            "filters_applied": filters,
        }
    )
    reserve_cache(destination, sum(p.stat().st_size for p, _ in files) + len(manifest_text))
    temporary = Path(tempfile.mkdtemp(prefix=".ingest-", dir=cache_root))
    source_dir = temporary / "source"
    source_dir.mkdir()
    complete = False
    keep_backup = False
    backup: Path | None = None
    try:
        for source, relative in files:
            target = source_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        (temporary / "manifest.json").write_text(manifest_text, encoding="utf-8")
        if (destination / "manifest.json").is_file():
            data = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
            if data.get("selection_revision") == SELECTION_REVISION:
                os.utime(destination, None)
                shutil.rmtree(temporary)
                complete = True
                return IngestedRepo(
                    repo_id,
                    commit_sha,
                    destination / "source",
                    tuple(data["files"]),
                    tuple(data.get("filters_applied", filters)),
                    True,
                )
        if destination.exists():
            backup = Path(tempfile.mkdtemp(prefix=".old-", dir=cache_root))
            backup.rmdir()
            os.replace(destination, backup)
        os.replace(temporary, destination)
        complete = True
    except Exception:
        if backup is not None and backup.exists() and not destination.exists():
            try:
                os.replace(backup, destination)
            except Exception:
                keep_backup = True
                raise
            backup = None
        raise
    finally:
        if backup is not None and backup.exists() and not keep_backup:
            shutil.rmtree(backup, ignore_errors=True)
        if not complete:
            shutil.rmtree(temporary, ignore_errors=True)
    os.utime(destination, None)
    return IngestedRepo(
        repo_id,
        commit_sha,
        destination / "source",
        tuple(relative_paths),
        filters,
        False,
    )


def ingest_zip(data: bytes | BinaryIO, filename: str | None = None) -> IngestedRepo:
    settings = get_settings()
    max_bytes = settings.max_zip_mb * 1024 * 1024
    stream = io.BytesIO(data) if isinstance(data, bytes) else data
    if stream.seek(0, os.SEEK_END) > max_bytes:
        raise ValueError(f"ZIP upload exceeds {settings.max_zip_mb} MB")
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="review-zip-") as temporary_dir:
        source_root = Path(temporary_dir).resolve()
        source_count = 0
        source_bytes = 0
        try:
            with zipfile.ZipFile(stream) as archive:
                members = archive.infolist()
                if len(members) > settings.max_source_files * 4:
                    raise ValueError("ZIP contains too many entries")
                for member in members:
                    member_path = PurePosixPath(member.filename)
                    if (
                        not member.filename
                        or member_path.is_absolute()
                        or "\\" in member.filename
                        or (member_path.parts and ":" in member_path.parts[0])
                        or any(part in {"..", ""} for part in member_path.parts)
                    ):
                        raise ValueError(f"Unsafe ZIP path: {member.filename}")
                    mode = member.external_attr >> 16
                    if stat.S_ISLNK(mode):
                        raise ValueError(f"ZIP contains a symlink: {member.filename}")
                    target = (source_root / Path(*member_path.parts)).resolve()
                    if not target.is_relative_to(source_root):
                        raise ValueError(f"ZIP path escapes its root: {member.filename}")
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    relative = Path(*member_path.parts)
                    if not _selected(relative):
                        continue
                    source_count += 1
                    source_bytes += member.file_size
                    if source_count > settings.max_source_files:
                        raise ValueError(
                            f"Repository exceeds {settings.max_source_files} source files"
                        )
                    if source_bytes > settings.max_repo_bytes:
                        raise ValueError("Repository exceeds the configured source byte limit")
                    if member.file_size > settings.max_file_bytes:
                        raise ValueError("ZIP member exceeds the configured per-file limit")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(member) as source, target.open("wb") as destination:
                        written = 0
                        while chunk := source.read(64 * 1024):
                            written += len(chunk)
                            actual_total = source_bytes - member.file_size + written
                            if written > member.file_size or actual_total > settings.max_repo_bytes:
                                raise ValueError(
                                    "ZIP contents exceed the configured source byte limit"
                                )
                            destination.write(chunk)
                        if written != member.file_size:
                            raise ValueError(f"Invalid ZIP member size: {member.filename}")
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as error:
            raise ValueError("Uploaded ZIP is invalid or uses unsupported compression") from error
        ingested = _cache_source(source_root, digest, digest, ("ignored non-source files",))
    return ingested


def ingest_git_url(url: str) -> IngestedRepo:
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("GitHub repository URL contains an invalid port") from error
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username
        or parsed.password is not None
        or port not in {None, 443}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Only public HTTPS GitHub repository URLs are supported")
    settings = get_settings()
    settings.repo_cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="review-clone-") as temporary_dir:
        clone_root = Path(temporary_dir) / "repo"
        command = [
            "git",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--no-tags",
            "--",
            url,
            str(clone_root),
        ]
        deadline = time.monotonic() + 120
        with subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=os.name == "posix",
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        ) as process:
            try:
                while process.poll() is None:
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(command, 120)
                    if _disk_bytes(clone_root) > settings.max_clone_bytes:
                        raise ValueError("Clone exceeds the temporary disk limit")
                    time.sleep(0.25)
            finally:
                if process.poll() is None:
                    if os.name == "posix":
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    else:
                        process.kill()
            if process.returncode:
                raise ValueError("Git clone failed. Check the public GitHub URL and retry.")
        if _disk_bytes(clone_root) > settings.max_clone_bytes:
            raise ValueError("Clone exceeds the temporary disk limit")
        commit_sha = subprocess.run(
            ["git", "-C", str(clone_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout.strip()
        return _cache_source(
            clone_root,
            f"{url.lower()}@{commit_sha}",
            commit_sha,
            ("shallow Git clone", "ignored non-source files"),
        )


def get_repo(repo_id: str) -> IngestedRepo:
    cache_root = get_settings().repo_cache_dir.resolve()
    candidate = (cache_root / repo_id).resolve()
    if not candidate.is_relative_to(cache_root) or not (candidate / "manifest.json").is_file():
        raise FileNotFoundError("Repository not found in the local cache")
    manifest = json.loads((candidate / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("selection_revision") != SELECTION_REVISION:
        raise FileNotFoundError(
            "Cached repository uses an outdated ingestion; re-ingest the source"
        )
    os.utime(candidate, None)
    return IngestedRepo(
        repo_id,
        manifest["commit_sha"],
        candidate / "source",
        tuple(manifest["files"]),
        tuple(manifest.get("filters_applied", ("cached repository",))),
        True,
    )


def retain_repo(repo_id: str) -> None:
    with _ACTIVE_REPOS_LOCK:
        _ACTIVE_REPOS[repo_id] = _ACTIVE_REPOS.get(repo_id, 0) + 1


def release_repo(repo_id: str) -> None:
    with _ACTIVE_REPOS_LOCK:
        count = _ACTIVE_REPOS.get(repo_id, 0)
        if count <= 1:
            _ACTIVE_REPOS.pop(repo_id, None)
        else:
            _ACTIVE_REPOS[repo_id] = count - 1
