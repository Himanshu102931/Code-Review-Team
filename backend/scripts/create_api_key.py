import argparse
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main() -> int:
    from app.auth import issue_key, list_keys, revoke_key

    parser = argparse.ArgumentParser(description="Manage Code Review Team service API keys")
    commands = parser.add_subparsers(dest="action", required=True)
    create_parser = commands.add_parser("create", help="issue a new key")
    create_parser.add_argument("--label", default="local")
    commands.add_parser("list", help="list key metadata")
    revoke_parser = commands.add_parser("revoke", help="revoke an active key")
    revoke_parser.add_argument("key_id")
    arguments = parser.parse_args()

    if arguments.action == "create":
        key_id, key = issue_key(arguments.label)
        print(f"Key ID: {key_id}")
        print(f"API key (shown once): {key}")
    elif arguments.action == "list":
        for key in list_keys():
            status = "revoked" if key["revoked_at"] else "active"
            print(f"{key['id']}\t{status}\t{key['label']}\t{key['created_at']}")
    elif not revoke_key(arguments.key_id):
        print(f"No active key found with ID {arguments.key_id}", file=sys.stderr)
        return 1
    else:
        print(f"Revoked key {arguments.key_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
