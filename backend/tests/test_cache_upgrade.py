"""Cache-upgrade compatibility for stale manifests and saved sessions."""

import json
from pathlib import Path

import pytest
from conftest import build_zip
from fastapi.testclient import TestClient

from app import store
from app.auth import issue_key, verify_and_record
from app.main import app
from app.repo import loader, static_checks
from app.repo.loader import get_repo, ingest_zip
from app.schemas import Finding, Severity

pytestmark = pytest.mark.usefixtures("isolated_settings")

DATA = build_zip(
    {
        "app.py": "VALUE = 1\n",
        "Caddyfile": "request_body {\n    max_size 54MB\n}\n",
    }
)


def _write_report(repo, findings=(), *, ran=("gitleaks", "ruff"), skipped=()) -> None:
    (repo.root.parent / "static_report.json").write_text(
        json.dumps(
            {
                "fingerprint": static_checks._fingerprint(),
                "findings": [finding.model_dump(mode="json") for finding in findings],
                "scanners_ran": list(ran),
                "scanners_skipped": list(skipped),
                "symbols": {},
                "secret_lines": {},
            }
        ),
        encoding="utf-8",
    )


def _age_manifest(repo) -> None:
    manifest = repo.root.parent / "manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data.pop("selection_revision")
    data["files"] = ["app.py"]
    manifest.write_text(json.dumps(data), encoding="utf-8")
    (repo.root / "Caddyfile").unlink()
    _write_report(repo)


def _answer_finding() -> Finding:
    return Finding(
        rule="answer-rule",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="VALUE = 1",
        severity=Severity.LOW,
        explanation="Answer evidence",
        category="bug",
    )


def _temporary_artifacts() -> list[str]:
    return [
        path.name
        for path in loader.get_settings().repo_cache_dir.iterdir()
        if path.name.startswith((".ingest-", ".old-"))
    ]


def _seed_session(raw_key: str, repo_id: str) -> str:
    key_id = verify_and_record(raw_key, "/test")
    store.record_repo_owner(repo_id, key_id)
    session_id = store.create_session(key_id, repo_id, "stale-upgrade")
    store.append_exchange(
        session_id, key_id, "Saved question", "**Saved answer**", [_answer_finding()]
    )
    return session_id


def test_stale_session_reopen_requires_reanalysis_and_keeps_conversation(issued_key) -> None:
    key_id = verify_and_record(issued_key, "/test")
    repo = ingest_zip(DATA)
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = _seed_session(issued_key, repo.repo_id)
    _write_report(repo)
    headers = {"X-API-Key": issued_key}

    with TestClient(app) as client:
        current = client.get(f"/v1/sessions/{session_id}/messages", headers=headers)
        assert current.status_code == 200
        assert current.json()["source_available"] is True
        assert current.json()["scan_available"] is True
        assert current.json()["repository"]["static_findings"] == []
        assert current.json()["messages"][1]["content"] == "**Saved answer**"
        assert current.json()["messages"][1]["findings"][0]["rule"] == "answer-rule"

    _age_manifest(repo)
    with pytest.raises(FileNotFoundError, match="outdated ingestion"):
        get_repo(repo.repo_id)

    with TestClient(app) as client:
        stale = client.get(f"/v1/sessions/{session_id}/messages", headers=headers)
        assert stale.status_code == 200
        body = stale.json()
        assert body["source_available"] is False
        assert body["scan_available"] is False
        assert body["repository"] is None
        assert [message["content"] for message in body["messages"]] == [
            "Saved question", "**Saved answer**"
        ]
        assert body["messages"][1]["findings"][0]["rule"] == "answer-rule"

        # Owner and expiry checks remain enforced.
        _, other_key = issue_key("other-upgrade")
        assert client.get(
            f"/v1/sessions/{session_id}/messages",
            headers={"X-API-Key": other_key},
        ).status_code == 404
        with store.connection() as conn:
            conn.execute("UPDATE sessions SET updated_at = 1 WHERE id = ?", (session_id,))
        assert client.get(f"/v1/sessions/{session_id}/messages", headers=headers).status_code == 404


@pytest.mark.parametrize("failure", ["validation", "capacity", "copy", "publish"])
def test_failed_replacement_preserves_old_cache_and_cleans_temporaries(
    issued_key, monkeypatch, failure
) -> None:
    repo = ingest_zip(DATA)
    session_id = _seed_session(issued_key, repo.repo_id)
    _age_manifest(repo)
    cache_dir = repo.root.parent
    manifest = cache_dir / "manifest.json"
    original_manifest = manifest.read_text(encoding="utf-8")
    original_report = (cache_dir / "static_report.json").read_text(encoding="utf-8")
    settings = loader.get_settings()

    if failure == "validation":
        def fail_bounded(root):
            raise ValueError("simulated validation failure")
        monkeypatch.setattr(loader, "_bounded_files", fail_bounded)
    elif failure == "capacity":
        settings.cache_max_bytes = 1
    elif failure == "copy":
        def fail_copy(source, target):
            raise OSError("simulated copy failure")
        monkeypatch.setattr(loader.shutil, "copyfile", fail_copy)
    elif failure == "publish":
        real_replace = loader.os.replace

        def fail_publish(source, target):
            if Path(source).name.startswith(".ingest-"):
                raise OSError("simulated publication failure")
            return real_replace(source, target)
        monkeypatch.setattr(loader.os, "replace", fail_publish)

    expected = ValueError if failure in {"validation", "capacity"} else OSError
    with pytest.raises(expected):
        ingest_zip(DATA)

    assert manifest.read_text(encoding="utf-8") == original_manifest
    assert (cache_dir / "static_report.json").read_text(encoding="utf-8") == original_report
    assert not (repo.root / "Caddyfile").exists()
    assert _temporary_artifacts() == []
    with pytest.raises(FileNotFoundError, match="outdated ingestion"):
        get_repo(repo.repo_id)

    with TestClient(app) as client:
        reopened = client.get(
            f"/v1/sessions/{session_id}/messages", headers={"X-API-Key": issued_key}
        )
        assert reopened.status_code == 200
        assert reopened.json()["source_available"] is False
        assert reopened.json()["messages"][1]["findings"][0]["rule"] == "answer-rule"

    if failure == "capacity":
        settings.cache_max_bytes = 100 * 1024 * 1024


def test_successful_reingestion_restores_saved_session(issued_key, quiet_review) -> None:
    repo = ingest_zip(DATA)
    session_id = _seed_session(issued_key, repo.repo_id)
    _age_manifest(repo)

    refreshed = ingest_zip(DATA)
    assert refreshed.repo_id == repo.repo_id
    assert refreshed.cache_hit is False
    assert "Caddyfile" in refreshed.files
    assert _temporary_artifacts() == []
    valid = get_repo(repo.repo_id)
    assert "Caddyfile" in valid.files
    assert valid.commit_sha == refreshed.commit_sha
    _write_report(valid)

    with TestClient(app) as client:
        headers = {"X-API-Key": issued_key}
        reopened = client.get(f"/v1/sessions/{session_id}/messages", headers=headers)
        assert reopened.status_code == 200
        body = reopened.json()
        assert body["source_available"] is True
        assert body["scan_available"] is True
        assert body["repository"]["file_count"] == len(refreshed.files)
        assert [message["content"] for message in body["messages"]] == [
            "Saved question", "**Saved answer**"
        ]
        assert body["messages"][1]["findings"][0]["rule"] == "answer-rule"

        follow_up = client.post(
            "/v1/agent/ask",
            headers=headers,
            json={"session_id": session_id, "query": "follow up"},
        )
        assert follow_up.status_code == 200
