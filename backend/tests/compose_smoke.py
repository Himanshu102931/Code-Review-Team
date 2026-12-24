"""Run on the disposable Compose CI network from inside the API container."""

import io
import zipfile

import httpx

from app.auth import issue_key, revoke_key


def smoke():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("app.py", "def answer(): return 42\n")
        archive.writestr("App.tsx", "export const App = () => <span>OK</span>")
    with httpx.Client(base_url="http://web", timeout=60, trust_env=False) as client:
        assert "Code Review Team" in client.get("/").raise_for_status().text
        assert "<svg" in client.get("/favicon.svg").raise_for_status().text
        ready = client.get("/v1/ready").raise_for_status().json()
        assert ready["status"] == "ready"
        assert ready["ai_review"]["secret_scanner"] == "available"
        assert not ready["ai_review"]["server_key_configured"]
        assert client.get("/v1/sessions").status_code == 401
        local = {"Origin": "http://localhost:3001", "X-Local-UI": "1"}
        assert client.get("/v1/sessions", headers=local).status_code == 401
        payload = {"repository_url": "https://github.com/example/demo", "message": "Summarize"}
        assert client.post("/v1/agent/review", json=payload).status_code == 401
        key_id, key = issue_key("compose-smoke")
        try:
            headers = {"X-API-Key": key}
            result = (
                client.post(
                    "/v1/repos/ingest",
                    headers=headers,
                    files={"file": ("fixture.zip", data.getvalue(), "application/zip")},
                )
                .raise_for_status()
                .json()
            )
            assert result["file_count"] == 2
            assert {"gitleaks", "tree-sitter", "bandit", "ruff"} <= set(result["scanners_ran"])
            assert not any("tree-sitter" in item for item in result["scanners_skipped"])
            response = client.post(
                "/v1/agent/ask",
                headers=headers,
                json={"repo_id": result["repo_id"], "query": "What does answer return?"},
            )
            assert response.status_code == 503
            assert response.json()["detail"]["telemetry"]["llm_calls"] == 0
        finally:
            revoke_key(key_id)


if __name__ == "__main__":
    smoke()
