"""Administrative commands for the Sentinel DNS database.

    python manage.py create-user alice --role viewer
    python manage.py reset-password admin
"""
from __future__ import annotations

import argparse
import getpass
import sys

from dnscore import db
from dnscore.config import load_config
from dnscore.errors import ValidationError
from dnscore.passwords import hash_password
from dnscore.repositories import sessions, users
from dnscore.timeutil import now_ts
from dnscore.validators import validate_password, validate_username


def _prompt_password(username: str) -> str:
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        raise ValidationError("Passwords do not match")
    return validate_password(first, username=username)


def create_user(args: argparse.Namespace) -> str:
    username = validate_username(args.username)
    conn = db.connect(load_config().db_path)
    try:
        db.init_schema(conn)
        users.create_user(conn, username, hash_password(_prompt_password(username)), args.role, now_ts())
    finally:
        conn.close()
    return f"Created {args.role} account '{username}'."


def reset_password(args: argparse.Namespace) -> str:
    username = validate_username(args.username)
    conn = db.connect(load_config().db_path)
    try:
        found = users.get_credentials(conn, username)
        if found is None:
            raise ValidationError(f"User '{username}' does not exist")
        users.set_password(conn, found[0].id, hash_password(_prompt_password(username)))
        sessions.revoke_user(conn, found[0].id)  # whoever knew the old password is signed out everywhere
    finally:
        conn.close()
    return f"Password for '{username}' updated; existing sessions were signed out."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sentinel DNS administration")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create a dashboard account")
    create.add_argument("username")
    create.add_argument("--role", choices=("admin", "viewer"), default="viewer")
    create.set_defaults(handler=create_user)
    reset = commands.add_parser("reset-password", help="set a new password for an account")
    reset.add_argument("username")
    reset.set_defaults(handler=reset_password)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        message = args.handler(args)
    except ValidationError as error:
        sys.stderr.write(f"error: {error}\n")
        return 1
    sys.stdout.write(message + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
