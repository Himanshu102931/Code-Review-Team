# Code Review Team

Code Review Team is a repository analysis service with a FastAPI backend and a React + TypeScript web client. The current implementation supports ZIP and public GitHub repository ingestion, deterministic static checks, repository questions and reviews over an authenticated API, and persistent conversation sessions.

## Run locally in VS Code

Open the repository root. Install Python 3.12, uv, Node 22+, Git, ripgrep and Gitleaks.
Run `npm --prefix web ci` once. If necessary, create `backend/.env` from the example
and configure Gemini privately. Never overwrite an existing configuration.
Press **Ctrl+Shift+B** and open [localhost:3001](http://localhost:3001).
Use **Tasks → Terminate Task** to stop both tasks. The development launcher
authenticates the local browser automatically on port 8001. The credential rotates
on restart and stays inside Python. Use this mode only on a trusted personal computer.
The normal API and public site still require service keys.

## Class integration

Use the [one-request JSON API](CLASS_API.md) from the integration server.
A class key grants access only to the review route. Keep it out of browser code.

## Backend quick start

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
cd backend
uv sync
if (!(Test-Path .env)) { Copy-Item .env.example .env }
uv run python scripts/create_api_key.py create --label local
uv run python -m uvicorn app.main:app --reload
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

![Saved response to a synthetic Python review in the local browser](images/local-review.png)

## Repository limits and safety

The service treats submitted repositories as untrusted input and does not execute their code. ZIP uploads are capped at 50 MB, source indexing is capped at 2,000 files, and extracted repository size is bounded by configuration. Scanner availability varies by language and installed tools; responses report scanners run or skipped.

## Current scope

The backend and web client are under active development. The Azure release checks are below. A measured benchmark report is still pending. See [DESIGN.md](DESIGN.md) for the interface design reference.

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

### Verifying a release on a small VM

1. Build on a larger runner. Keep one Uvicorn process per SQLite database and
   cache. Compose limits the API to 600 MiB and Caddy to 96 MiB. Start with a
   32 MiB source budget and 2 MiB per file. A busy worker returns 503 with
   Retry-After. Git clone disk use is sampled, so also set a host disk quota.
2. Check `docker compose ps`, `/v1/health` and `/v1/ready`. Caddy health
   checks that the built homepage loads on its loopback-only listener.
   Readiness covers storage and reports
   scanner and server-key availability. Neither check contacts an AI provider.
   Set `CRT_REVISION` to the deployed commit SHA when starting the release.
   For a VM that builds from the checked-out revision, run the following from
   the repository root on the VM.

   ```bash
   CRT_REVISION="$(git rev-parse HEAD)" docker compose up -d --build --wait
   ```

   Run **Verify Azure deployment** in GitHub Actions for the same revision.
   It checks the public homepage, favicon, readiness and class API authentication.
3. Verify the public HTTPS certificate, homepage and `/v1/ready` through the
   same hostname. Use Check connection with a separate revocable test key.
   Submit a small synthetic ZIP containing a Python function. Confirm that
   Gitleaks and tree-sitter ran. Use Run checks again to bypass a cached report.
4. With permission to spend provider quota, ask what the function returns.
   Verify the answer against the fixture and reopen the saved session. The
   legacy telemetry field ttft_ms measures time to the first response chunk
   after validation. It does not measure the provider's first generated token.
5. Record peak memory and disk use during a representative review with
   `docker stats` and `df -h`. Configure Azure cost alerts and monitor restarts.
   The 1 GB VM still needs load testing. The smoke workflow exercises HTTP with
   an isolated database and no paid model call. It cannot validate Azure TLS.

For the local regression suite, run `uv run pytest` in backend. On Windows
where Application Control blocks the launcher, use `uv run python -m pytest`.
In web, run `npm ci`, `npm run build` and `npm test`. Tests use Edge on
Windows or an installed Playwright Chromium browser on Linux.
