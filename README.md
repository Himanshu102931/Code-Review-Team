# Code Review Team

Code Review Team is a repository analysis service with a FastAPI backend and a React + TypeScript web client. The current implementation supports ZIP and public GitHub repository ingestion, deterministic static checks, repository questions and reviews over an authenticated API, and persistent conversation sessions.

## Backend quick start

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
cd backend
uv sync
Copy-Item .env.example .env
uv run python scripts/create_api_key.py create --label local
uv run uvicorn app.main:app --reload
```

Set `GEMINI_API_KEY` in `backend/.env` or send a provider and provider key with API requests. Keep `.env` private. The API key printed by the key command is shown once; store it as `CODE_REVIEW_API_KEY` for the CLI.

API documentation is available at `http://127.0.0.1:8000/docs`. The service exposes health and readiness checks, repository ingestion, agent requests, and session management. `backend/cli.py` provides a command line client.

## Web client

In another terminal:

```powershell
cd web
npm ci
npm run dev
```

Open `http://localhost:3000`, enter the service API key created above, then submit a public GitHub URL or ZIP file. The service API key and optional provider key are held in page memory and sent to the configured API address. For a remote backend, set `CORS_ORIGINS` in `backend/.env` to include the web client origin.

## Screenshots

<!-- Add a screenshot of a real, connected review workspace after a live run. -->

## Repository limits and safety

The service treats submitted repositories as untrusted input and does not execute their code. ZIP uploads are capped at 50 MB, source indexing is capped at 2,000 files, and extracted repository size is bounded by configuration. Scanner availability varies by language and installed tools; responses report scanners run or skipped.

## Current scope

The backend and web client are under active development. Production deployment and a measured benchmark report have not been added yet. See [DESIGN.md](DESIGN.md) for the interface design reference.

### Deployment and scanner boundaries

Use one API instance behind Caddy. Set the production CORS allow-list to the exact
HTTPS web origin, including a nonstandard port if applicable. Publish only ports
80 and 443. Restrict SSH to administrator addresses in the Azure network security
group. CORS controls browser reads. Every private request still needs a service key.
Caddy allows 54 MB including multipart framing. ZIP content has a separate 50 MiB limit.

The backend image includes Gitleaks 8.24.3, ripgrep, Ruff, Bandit, Radon and
offline Python, JavaScript, TypeScript and TSX grammars. Install Gitleaks locally
before requesting an AI review. Static analysis remains available without it.
To provision additional grammars during trusted setup, use the language pack's
Pack.download with the intended language names. Review requests never install tools.
Optional oxlint must be preinstalled (recommended 1.99.0). Semgrep requires a
preinstalled binary and a trusted local SEMGREP_RULES file outside the repository cache.
Inspect Skipped checks for actual coverage.

**Proposed isolation step.** Run scans in a disposable non-root worker with a
read-only source mount, no provider credentials, no network or Docker socket,
a bounded scratch volume and CPU, memory, process and time limits. Validate the
returned report before handing masked excerpts to the API. The current subprocesses
still share the API container, so use a trusted audience until this is in place.
