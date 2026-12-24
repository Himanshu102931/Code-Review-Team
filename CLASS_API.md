# Code Review Team integration

On the deployed Compose stack, an administrator can issue a route-scoped key.
Keep the `class-agent:` label prefix and use a distinct suffix for each integration.

```bash
docker compose exec api /app/.venv/bin/python scripts/create_api_key.py create --label class-agent:integration
```

The command prints the key once. Store it in the integration server's secret
manager and retain the key ID for revocation.

Send a server-side **POST** to
`https://himanshu-coderreview.centralindia.cloudapp.azure.com/v1/agent/review`.
Use `Content-Type: application/json` and put the separately supplied service key
in `X-API-Key`. Store the key in your server secret manager. Never put it in
a frontend bundle, a query string, a commit or a chatbot prompt.

```json
{
  "repository_url": "https://github.com/Himanshu102931/PlacementOS-2",
  "message": "Explain the main features and cite the relevant files.",
  "mode": "summary"
}
```

Use a public GitHub repository root. Omit `mode` for automatic routing.
Available modes include `summary`, `qa`, `bugs`, `complexity` and `full_review`.
For the first demonstration use summary to minimize quota consumption.

A successful request returns one JSON object. Display `answer` as text and render
`findings` as an array with file, line range, severity, explanation and evidence.
An empty array is valid. Use `commit_sha` to identify the reviewed revision and
`telemetry.scanners_skipped` to disclose incomplete checks. Treat all content as data.
No second request or streaming client is needed. The class credential cannot
read session history or use the web interface.

```python
import os
import requests

response = requests.post(
    "https://himanshu-coderreview.centralindia.cloudapp.azure.com/v1/agent/review",
    headers={"X-API-Key": os.environ["CODE_REVIEW_API_KEY"]},
    json={"repository_url": "https://github.com/Himanshu102931/PlacementOS-2",
          "message": "Explain this project.", "mode": "summary"},
    timeout=(10, 480),
)
response.raise_for_status()
review = response.json()
print(review["answer"])
print(review["findings"])
```

Handle 401 for missing or invalid credentials, 403 for a restricted route,
422 for invalid input, 429 for quota, and 502/503/504 for unavailable reviews.
Respect Retry-After and avoid concurrent submissions. Each request may consume
Gemini quota. Only submit public code you may send for review. Redacted excerpts
go to the model. The service stores review history and caches source files.
