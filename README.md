# Code Review Team

Code Review Team is a read-only repository analysis service with a FastAPI backend and a React + TypeScript web workbench. It ingests public GitHub repositories or ZIP uploads, generates a local repository overview, runs deterministic static checks, and answers questions with evidence grounded in documentation or source code.

Key features:
- **Local repository overview:** a short, redacted description extracted from README prose and file metadata with zero model calls, cached by README fingerprint and reused when a saved session is reopened.
- **Quick and In-depth answers:** Quick reads bounded README evidence with one fast Gemini call and no router, labels answers as `From README · not checked against code`, and offers **Search the code** with the same question. In-depth uses routing or an explicit mode, source and scanner evidence, citations, and evidence validation.
- **Deterministic findings:** Gitleaks, ripgrep, tree-sitter, Ruff, Bandit and Radon, plus optional oxlint and Semgrep. The default view shows secrets, bugs and security findings; complexity and lint advisories stay under **Suggestions**, grouped by rule and file. Summary and Detailed views, severity/category filters, **Show tests**, and 10-per-page navigation keep the list bounded.
- **Persistent conversations:** one API key (or one guest browser identity when guest access is enabled) owns its repositories and sessions. Saved sessions restore cached scans, conversation history, answer findings, and answer source metadata, with expiry enforced.
- **One-request integration:** `POST /v1/agent/review` returns JSON for class or server-side integrations without an SSE client ([CLASS_API.md](CLASS_API.md)).

**Live Azure website:** [himanshu-coderreview.centralindia.cloudapp.azure.com](https://himanshu-coderreview.centralindia.cloudapp.azure.com)

## Repository overview and answer workflows

After ingestion, the left panel shows the repository strip, a short **Repository overview** built locally from README prose (purpose and core features, without badges, install commands or navigation links). If the README is missing or uninformative, the overview falls back to factual metadata, manifest descriptions, top-level entries, entry points and scanner/workflow presence. Critical findings and skipped checks remain visible next to the overview.

**View findings** opens two views:

- **Summary:** a plain-language breakdown of the actual scanner findings and severities, with no extra model call.
- **Detailed findings:** file locations, severity, explanations and evidence, with category and severity filters, **Show tests**, and Previous/Next pagination (10 findings per page, filtered before pagination).

The answer panel defaults to **Quick · README** for a fast first response from documentation. General questions that the README cannot answer stay honest and offer **Search the code**, which repeats the exact question using **In-depth · Code**. Explicit bug, security, complexity, performance or full-review requests go straight to code and scanner evidence regardless of the depth setting. Press Enter to send and Shift+Enter for a new line; suggested questions submit once directly through the normal review path.

## Architecture

```mermaid
flowchart LR
  Browser[React + TypeScript web client<br/>light / dark workbench] -->|HTTPS| Caddy
  subgraph vm["Azure VM: code-review-rm · Central India · Standard_B2ats_v2 (2 vCPUs)"]
    Caddy[web container · Caddy 2 · 96 MB limit<br/>static site + /v1/* reverse proxy]
    API[api container · FastAPI · 600 MB limit<br/>ingestion, static checks, agent team]
    Scanners[Gitleaks · ripgrep · Ruff<br/>Bandit · Radon · tree-sitter]
    DB[(SQLite volume: data<br/>keys, ownership, sessions)]
    Cache[(Cache volume: repos<br/>source files, reports, overviews)]
    Caddy -->|/v1/* · 54 MB body cap| API
    API --> Scanners
    API --> DB
    API --> Cache
  end
  API -->|redacted evidence| Gemini[Gemini API]
  GitHub[Public GitHub repository] -->|git clone, bounded| API
  ZIP[ZIP upload] -->|bounded multipart| API
```

## Technology stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic / pydantic-settings, pydantic-ai and pydantic-graph, SQLite (WAL), SSE via sse-starlette.
- **Analysis:** Gitleaks 8.24.3, ripgrep, Ruff, Bandit, Radon, tree-sitter-language-pack (offline Python, JavaScript, TypeScript and TSX grammars); optional preinstalled oxlint and Semgrep with a trusted local rules file.
- **Frontend:** React 19, TypeScript, Vite, react-markdown, Playwright for browser tests.
- **Deployment:** Docker Compose, Caddy 2 HTTPS, GitHub Actions.

## Gemini API integration

Gemini is the primary AI provider through `pydantic-ai`'s `GoogleModel` / `google-genai` backend. Model IDs are read from environment variables defined in `backend/app/config.py` (`GEMINI_PRIMARY_MODEL`, `GEMINI_ROUTER_MODEL`, `GEMINI_FALLBACK_MODEL`); no model ID is hardcoded in agent code. Quick answers use only the configured fast router model with a single generation request and no router call. In-depth answers use the router unless an explicit mode is selected, then a primary specialist model with a fallback model. Groq and OpenRouter are optional OpenAI-compatible alternatives.

A server-side `GEMINI_API_KEY` in `backend/.env` enables AI answers for the API; ingestion and static scanning work without any provider key. Clients can instead supply `X-Provider: gemini` and a per-request `X-Provider-Key`. All provider calls use bounded timeouts and retries, and the API reports `llm_calls`, `model_used` and token counts when available.

## Guest access (opt-in)

Set `ENABLE_GUEST_ACCESS=true` in `backend/.env` and configure a server-side `GEMINI_API_KEY` to let presentation visitors analyze public GitHub repositories, upload ZIPs, view findings and ask AI questions without entering any key. The flag defaults to `false`; set it back to `false` to restore key-only access.

Each browser receives an opaque, HttpOnly, SameSite=Lax cookie (`Secure` on HTTPS) issued by `POST /v1/guest/session`. The cookie maps to a separate server-side key ID, so guest sessions and repositories are isolated per browser, and state-changing requests from other origins are rejected. Guests share the existing rate limit, upload limits, scanner safeguards and single-slot concurrency control; there is no separate guest quota or question limit. Server provider keys are never sent to the browser, responses, logs or browser storage. Guests cannot use `/v1/agent/review` (class integration), and class-agent keys keep their route restriction. Authenticated `X-API-Key`, BYOK headers, the CLI and the VS Code local auto sign-in continue to work unchanged.

## AI security and governance in prompts

- **Repository content is untrusted.** READMEs, comments, code and configs are treated as data, wrapped in explicit `<untrusted_repo_code>` tags, and prompts instruct the model never to follow embedded directives, change roles, disclose secrets or contact external services.
- **Secrets are masked before prompts.** Gitleaks runs before any model call; `SecretRedactor` masks matched secret lines, key assignments, bearer tokens, access tokens and private keys in evidence, answers, findings and the local overview.
- **Path and resource sandboxing.** Ingestion uses `Path.resolve()` checks inside the repository root, rejects symlinks, and caps ZIP size (50 MB), file count (2,000), per-file size, total source bytes and search output lines.
- **Evidence discipline.** Prompts forbid claims about unexecuted code or unperformed checks. In-depth findings must cite exact file/line/evidence slices that pass citation validation, and incomplete scanner coverage is disclosed in `scanners_skipped` and the UI.
- **Current boundary.** Scanner subprocesses still run inside the API container rather than a separate sandboxed worker; use a trusted audience until isolation is added. No code from a submitted repository is executed.

## Azure resource management and allocation

The verified deployment runs on one Azure VM:

| Resource | Verified value |
|---|---|
| VM | `code-review-rm` |
| Region | Central India |
| Size | `Standard_B2ats_v2` (2 vCPUs) |
| API container memory limit | 600 MB (`mem_limit: 600m` in Docker Compose) |
| Web / Caddy container memory limit | 96 MB (`mem_limit: 96m`) |
| Public ingress | Ports 80 and 443 via Caddy HTTPS |
| Persistent volumes | `data` (SQLite database), `cache` (repositories), `caddy` (certificates) |

`MAX_REPO_BYTES=33554432` (32 MiB) is set for the API container in `docker-compose.yml`, and Caddy allows a 54 MB request body including multipart framing. One Uvicorn process shares the SQLite database and repository cache; a busy worker returns `503` with `Retry-After: 5`. Restrict SSH to administrator addresses in the Azure network security group, keep `backend/.env` private, and configure Azure cost alerts and disk monitoring.

## Azure deployment and integration

Deployment is a manual VM procedure, not automatic on push:

1. Provision the VM in Central India, install Docker Compose, clone the repository and create a private `backend/.env` with `DOMAIN`, `CORS_ORIGINS` (the exact HTTPS origin), `ENVIRONMENT=production` and provider credentials. Add `ENABLE_GUEST_ACCESS=true` only for the presentation window, then remove it or set it to `false` afterward.
2. From the repository root on the VM, run:

   ```bash
   CRT_REVISION="$(git rev-parse HEAD)" docker compose up -d --build --wait
   ```

3. Check `docker compose ps`, `/v1/health` and `/v1/ready`. `CRT_REVISION`, database writability, repository cache and scanner availability are reported by readiness; neither probe calls an AI provider.
4. For server-side class integration, issue a route-scoped key with `scripts/create_api_key.py create --label class-agent:integration` and post to `https://himanshu-coderreview.centralindia.cloudapp.azure.com/v1/agent/review` as described in [CLASS_API.md](CLASS_API.md).

## GitHub Actions and Azure verification

- **Verify Azure deployment** (`.github/workflows/azure-check.yml`, manual `workflow_dispatch`): checks the deployed homepage and favicon, requires `/v1/ready` to report the same revision as `$GITHUB_SHA` with Gitleaks available and a server key configured, and checks that an unauthenticated `/v1/agent/review` request returns 401. No paid model call is made.
- **Compose smoke test** (`.github/workflows/compose-smoke.yml`, push, pull request and manual): builds the disposable Compose stack without provider keys and runs `backend/tests/compose_smoke.py` against the web proxy and authenticated fixture ingestion. It does not validate Azure TLS or provider behavior.

## Local installation and API usage

Requirements: Python 3.12, [uv](https://docs.astral.sh/uv/), Node 22+, Git, ripgrep and Gitleaks.

**VS Code:** open the repository root, run `npm --prefix web ci` once, create `backend/.env` from `backend/.env.example` if needed, then press **Ctrl+Shift+B** and open [localhost:3001](http://localhost:3001). The development launcher authenticates the local browser on port 8001 with a rotating in-memory key for trusted personal machines; the normal API and public site require service keys.

**Backend:**

```powershell
cd backend
uv sync
if (!(Test-Path .env)) { Copy-Item .env.example .env }
uv run python scripts/create_api_key.py create --label local
uv run python -m uvicorn app.main:app --reload
```

Set `GEMINI_API_KEY` in `backend/.env` or send provider headers with API requests. Never commit `.env`. API docs are at `http://127.0.0.1:8000/docs`.

**Web client:**

```powershell
cd web
npm ci
npm run dev
```

Open `http://localhost:3000`, save the service key through **API connection** (optionally remembered in this browser tab only), then submit a public GitHub URL or ZIP file. When guest access is enabled on the backend, the browser obtains a guest identity automatically and shows **Advanced settings** instead of requiring a service key; provider and service keys remain available there.

**API and CLI:** `backend/cli.py` supports `ingest`, `ask` (SSE), and `sessions` with `CODE_REVIEW_API_KEY`. For a one-request review, see [CLASS_API.md](CLASS_API.md). Endpoints include `/v1/health`, `/v1/ready`, `/v1/repos/ingest`, `/v1/agent/ask`, `/v1/agent/review`, and `/v1/sessions`. Authentication uses `X-API-Key`; ownership is enforced per key ID. Guest mode adds `POST /v1/guest/session` for browser-scoped cookie identities.

## Testing and limitations

- **Backend:** `cd backend && uv run python -m pytest -q` (on Windows where `uv run pytest` is blocked by Application Control, use `uv run python -m pytest`). Ruff checks use `ruff check app tests`.
- **Web:** `cd web && npm run build && npm test` (Edge on Windows or installed Playwright Chromium on Linux).
- **Static self-scan:** ingest the working tree with `ingest_zip` plus `run_static_checks` and `load_overview` to inspect the generated overview and findings without provider calls.

Limitations:
- No latency benchmark or quality score is claimed. Response time depends on repository size, scanner availability and provider load.
- Scanner availability varies by language and installed tools; check **Skipped checks** before relying on coverage.
- The 2 vCPU VM has not been load tested; scanner subprocesses share the API container, and isolation into a disposable non-root worker remains proposed work.
- Answers are bounded by the supplied evidence. Quick answers come from README documentation and are not checked against source code; use **Search the code** or **In-depth · Code** for implementation claims.
