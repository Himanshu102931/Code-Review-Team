import argparse
import json
import os
import sys
from pathlib import Path

import httpx


def _headers(api_key: str, provider: str | None, provider_key: str | None) -> dict[str, str]:
    headers = {"X-API-Key": api_key}
    if provider and provider_key:
        headers["X-Provider"] = provider
        headers["X-Provider-Key"] = provider_key
    return headers


def _ingest(arguments: argparse.Namespace, client: httpx.Client, headers: dict[str, str]) -> int:
    endpoint = f"{arguments.base_url.rstrip('/')}/v1/repos/ingest"
    if arguments.zip_file:
        path = Path(arguments.zip_file)
        with path.open("rb") as stream:
            response = client.post(
                endpoint,
                headers=headers,
                files={"file": (path.name, stream, "application/zip")},
            )
    else:
        response = client.post(endpoint, headers=headers, data={"url": arguments.url})
    response.raise_for_status()
    print(json.dumps(response.json(), indent=2))
    return 0


def _ask(arguments: argparse.Namespace, client: httpx.Client, headers: dict[str, str]) -> int:
    payload: dict[str, str] = {"query": arguments.query}
    if arguments.repo_id:
        payload["repo_id"] = arguments.repo_id
    if arguments.session_id:
        payload["session_id"] = arguments.session_id
    if arguments.mode:
        payload["mode"] = arguments.mode
    endpoint = f"{arguments.base_url.rstrip('/')}/v1/agent/ask"
    with client.stream("POST", endpoint, headers=headers, json=payload) as response:
        if response.is_error:
            response.read()
        response.raise_for_status()
        event = "message"
        data_lines: list[str] = []
        for line in response.iter_lines():
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
            elif not line and data_lines:
                data = json.loads("\n".join(data_lines))
                if event == "token":
                    print(data.get("text", ""), end="", flush=True)
                elif event == "step":
                    print(f"[{data.get('name', 'step')}]", file=sys.stderr)
                elif event == "result":
                    print()
                    print(json.dumps(data, indent=2))
                elif event == "error":
                    print(json.dumps(data), file=sys.stderr)
                    return 1
                event = "message"
                data_lines.clear()
    return 0


def _sessions(arguments: argparse.Namespace, client: httpx.Client, headers: dict[str, str]) -> int:
    base = f"{arguments.base_url.rstrip('/')}/v1/sessions"
    if arguments.session_command == "list":
        response = client.get(base, headers=headers)
        response.raise_for_status()
        print(json.dumps(response.json(), indent=2))
    elif arguments.session_command == "create":
        response = client.post(
            base,
            headers=headers,
            json={"repo_id": arguments.repo_id, "title": arguments.title},
        )
        response.raise_for_status()
        print(json.dumps(response.json(), indent=2))
    elif arguments.session_command == "messages":
        response = client.get(f"{base}/{arguments.session_id}/messages", headers=headers)
        response.raise_for_status()
        print(json.dumps(response.json(), indent=2))
    else:
        response = client.delete(f"{base}/{arguments.session_id}", headers=headers)
        response.raise_for_status()
        print(f"Deleted session {arguments.session_id}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Headless Code Review Team API client")
    parser.add_argument(
        "--base-url", default=os.getenv("CODE_REVIEW_API_URL", "http://127.0.0.1:8000")
    )
    parser.add_argument("--api-key", default=os.getenv("CODE_REVIEW_API_KEY"))
    parser.add_argument("--provider", choices=["gemini", "groq", "openrouter"])
    parser.add_argument("--provider-key", default=os.getenv("CODE_REVIEW_PROVIDER_KEY"))
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="ingest a ZIP or public GitHub repository")
    source = ingest.add_mutually_exclusive_group(required=True)
    source.add_argument("--zip", dest="zip_file")
    source.add_argument("--url")
    ask = commands.add_parser("ask", help="ask the review agent about an ingested repository")
    ask.add_argument("--repo-id", help="repository id from the ingest step")
    ask.add_argument("--session-id", help="continue an existing conversation session")
    ask.add_argument("--query", required=True)
    ask.add_argument(
        "--mode",
        choices=["summary", "bugs", "security", "complexity", "qa", "full_review"],
    )
    sessions = commands.add_parser("sessions", help="manage conversation sessions")
    session_commands = sessions.add_subparsers(dest="session_command", required=True)
    session_commands.add_parser("list", help="list your sessions")
    session_create = session_commands.add_parser("create", help="create a session for a repo")
    session_create.add_argument("--repo-id", required=True)
    session_create.add_argument("--title", default="")
    session_messages = session_commands.add_parser("messages", help="read a session's messages")
    session_messages.add_argument("session_id")
    session_delete = session_commands.add_parser("delete", help="delete a session")
    session_delete.add_argument("session_id")
    arguments = parser.parse_args()

    if not arguments.api_key:
        parser.error("Set CODE_REVIEW_API_KEY or pass --api-key")
    if bool(arguments.provider) != bool(arguments.provider_key):
        parser.error("--provider and --provider-key must be supplied together")
    if arguments.command == "ask" and not (arguments.repo_id or arguments.session_id):
        parser.error("ask requires --repo-id or --session-id")

    headers = _headers(arguments.api_key, arguments.provider, arguments.provider_key)
    try:
        with httpx.Client(timeout=httpx.Timeout(310, connect=10)) as client:
            if arguments.command == "ingest":
                return _ingest(arguments, client, headers)
            if arguments.command == "sessions":
                return _sessions(arguments, client, headers)
            return _ask(arguments, client, headers)
    except httpx.HTTPStatusError as error:
        print(
            f"HTTP {error.response.status_code}: {error.response.text}",
            file=sys.stderr,
        )
        return 1
    except httpx.RequestError as error:
        print(f"Request failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
