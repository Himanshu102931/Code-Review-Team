import io
import shutil
import subprocess
import sys

import pytest
from conftest import build_zip
from fastapi.testclient import TestClient

from app.config import get_settings
from app.repo import loader, static_checks
from app.repo.indexer import search_repo

pytestmark = pytest.mark.usefixtures("isolated_settings")


def test_file_and_cache_limits():
    settings = get_settings()
    settings.max_file_bytes = 4
    with pytest.raises(ValueError, match="per-file"):
        loader.ingest_zip(io.BytesIO(build_zip({"big.py": "12345"})))
    repo = loader.ingest_zip(io.BytesIO(build_zip({"a.py": "pass"})))
    settings.cache_max_bytes = loader._disk_bytes(repo.root.parent)
    loader.retain_repo(repo.repo_id)
    try:
        with pytest.raises(ValueError, match="cache is full"):
            loader.ingest_zip(build_zip({"b.py": "pass"}))
        assert repo.root.is_dir()
    finally:
        loader.release_repo(repo.repo_id)
    loader.ingest_zip(build_zip({"b.py": "pass"}))
    assert not repo.root.exists()


def test_search_cap_and_cleanup(monkeypatch):
    repo = loader.ingest_zip(build_zip({"a.py": "pass"}))
    get_settings().max_rg_lines = 2
    popen = subprocess.Popen
    processes = []

    def fake(command, **kwargs):
        child = popen([sys.executable, "-c", "for i in range(100000): print(i)"], **kwargs)
        processes.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", fake)
    assert search_repo(repo, "example") == (["0", "1"], True)
    assert processes[0].poll() is not None


def test_cached_profile_changes():
    before = static_checks._fingerprint()
    get_settings().max_static_findings += 1
    assert before != static_checks._fingerprint()


async def test_single_work_slot_rejects_overlap_and_recovers():
    from app.main import WorkLimit

    async def fail(*args):
        raise RuntimeError("test")

    messages = []

    async def send(event):
        messages.append(event)

    limit = WorkLimit(fail)
    scope = {"type": "http", "method": "POST", "path": "/v1/agent/ask"}
    with limit.slot:
        await limit(scope, None, send)
        assert messages[0]["status"] == 503
        assert (b"retry-after", b"5") in messages[0]["headers"]
    with pytest.raises(RuntimeError):
        await limit(scope, None, send)
    assert not limit.slot.locked()


def test_evicted_source_keeps_history(issued_key):
    from app import store
    from app.auth import verify_and_record
    from app.main import app

    repo = loader.ingest_zip(build_zip({"app.py": "pass"}))
    owner = verify_and_record(issued_key, "/v1/sessions")
    store.record_repo_owner(repo.repo_id, owner)
    headers = {"X-API-Key": issued_key}
    with TestClient(app) as client:
        session = client.post("/v1/sessions", headers=headers, json={"repo_id": repo.repo_id})
        sid = session.json()["id"]
        path = f"/v1/sessions/{sid}/messages"
        assert client.get(path, headers=headers).json()["source_available"]
        shutil.rmtree(repo.root.parent)
        assert not client.get(path, headers=headers).json()["source_available"]
        result = client.post(
            "/v1/agent/ask", headers=headers, json={"session_id": sid, "query": "Explain"}
        )
        assert result.status_code == 404 and "expired" in result.json()["detail"]


def test_clone_budget_and_private_diagnostics(monkeypatch):
    class FakeClone:
        returncode = 1
        stderr = "private diagnostic"

        def __init__(self, *args, **kwargs):
            assert kwargs["stderr"] == subprocess.DEVNULL

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def poll(self):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", FakeClone)
    with pytest.raises(ValueError, match="Git clone failed") as failure:
        loader.ingest_git_url("https://github.com/example/sample")
    assert "private diagnostic" not in str(failure.value)
    FakeClone.returncode = 0
    monkeypatch.setattr(loader, "_disk_bytes", lambda path: get_settings().max_clone_bytes + 1)
    with pytest.raises(ValueError, match="disk limit"):
        loader.ingest_git_url("https://github.com/example/sample")
