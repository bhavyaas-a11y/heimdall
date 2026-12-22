"""Local operator commands for creating users and registering OAuth clients."""
import argparse
import csv
import json
import sys
from pathlib import Path

from sqlalchemy import select

from app.db import SessionLocal, init_db
from app.models import OAuthClient, User
from app.security.client_secrets import hash_client_secret
from app.security.passwords import hash_password


def add_user(db, username: str, password: str, name: str | None = None, email: str | None = None) -> None:
    if db.scalar(select(User).where(User.username == username)):
        raise ValueError(f"User already exists: {username}")
    db.add(User(username=username, password_hash=hash_password(password), name=name, email=email))
    db.commit()


def register_client(db, client_id: str, redirect_uris: list[str], secret: str) -> None:
    if not redirect_uris or any(not uri for uri in redirect_uris):
        raise ValueError("At least one non-empty redirect URI is required")
    secret_hash = hash_client_secret(secret)
    existing = db.get(OAuthClient, client_id)
    if existing:
        existing.secret_hash = secret_hash
        existing.redirect_uris_json = json.dumps(redirect_uris)
    else:
        db.add(OAuthClient(
            client_id=client_id,
            secret_hash=secret_hash,
            redirect_uris_json=json.dumps(redirect_uris),
        ))
    db.commit()


def main() -> int:
    parser = argparse.ArgumentParser(description="Aegis Gate local administration")
    sub = parser.add_subparsers(dest="command", required=True)

    user = sub.add_parser("create-user", help="Create one local user")
    user.add_argument("--username", required=True)
    user.add_argument("--password", required=True)
    user.add_argument("--name")
    user.add_argument("--email")

    importer = sub.add_parser("import-users", help="Import username,password,name,email CSV")
    importer.add_argument("--file", required=True)

    client = sub.add_parser("register-client", help="Register or rotate an OAuth client secret")
    client.add_argument("--client-id", required=True)
    client.add_argument("--redirect-uri", action="append", required=True)
    client.add_argument("--secret", required=True)

    args = parser.parse_args()
    init_db()
    try:
        with SessionLocal() as db:
            if args.command == "create-user":
                add_user(db, args.username, args.password, args.name, args.email)
                print(f"Created user: {args.username}")
            elif args.command == "register-client":
                register_client(db, args.client_id, args.redirect_uri, args.secret)
                print(f"Registered client: {args.client_id}")
            elif args.command == "import-users":
                count = 0
                with Path(args.file).open(newline="", encoding="utf-8") as source:
                    reader = csv.DictReader(source)
                    required = {"username", "password"}
                    if not reader.fieldnames or not required.issubset(reader.fieldnames):
                        raise ValueError("CSV must include username and password columns")
                    for row in reader:
                        add_user(db, row["username"], row["password"], row.get("name"), row.get("email"))
                        count += 1
                print(f"Imported {count} users")
        return 0
    except (ValueError, OSError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
