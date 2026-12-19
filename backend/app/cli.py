"""Secure CLI provisioning tool for SentinelX initial SUPER_ADMIN account."""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import func

from backend.app.database import models, repositories
from backend.app.database.connection import SessionLocal, backup_database, init_db, restore_database
from backend.app.middleware.security import hash_password


def _validate_password(password: str) -> None:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
        raise ValueError("Password must include at least one uppercase letter and one digit.")


def create_super_admin(username: str, email: str, full_name: str, password: str) -> models.User:
    _validate_password(password)
    init_db()
    db = SessionLocal()
    try:
        normalized_email = email.strip().lower()
        normalized_username = username.strip()
        existing = (
            db.query(models.User)
            .filter(
                (models.User.username == normalized_username)
                | (func.lower(models.User.email) == normalized_email)
            )
            .first()
        )
        if existing is not None:
            raise ValueError(f"User '{normalized_username}' or email '{normalized_email}' already exists.")

        user = models.User(
            username=normalized_username,
            email=normalized_email,
            full_name=full_name.strip(),
            password_hash=hash_password(password),
            role="SUPER_ADMIN",
            is_active=True,
            is_verified=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        repositories.log_audit_event(
            db,
            action="CLI_CREATE_SUPER_ADMIN",
            target_resource=user.username,
            outcome="SUCCESS",
            actor_user_id=user.id,
            actor_username="cli",
        )
        return user
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.app.cli", description="SentinelX Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    admin_cmd = sub.add_parser("create-super-admin", help="Provision an initial SUPER_ADMIN account")
    admin_cmd.add_argument("--username", required=True, help="Super admin username")
    admin_cmd.add_argument("--email", required=True, help="Super admin email")
    admin_cmd.add_argument("--full-name", default="SentinelX Super Admin", help="Full name")
    admin_cmd.add_argument(
        "--password-env",
        default="SENTINELX_ADMIN_PASSWORD",
        help="Environment variable containing the password (if omitted, prompts securely)",
    )

    backup_cmd = sub.add_parser("backup-db", help="Back up the SentinelX database")
    backup_cmd.add_argument("--output", required=True, help="Destination backup file path")

    restore_cmd = sub.add_parser("restore-db", help="Restore the SentinelX database from backup")
    restore_cmd.add_argument("--input", required=True, help="Source backup file path")

    args = parser.parse_args(argv)
    if args.command == "backup-db":
        out = backup_database(args.output)
        print(f"Database backup written to {out}")
        return 0
    if args.command == "restore-db":
        dst = restore_database(args.input)
        print(f"Database restored to {dst}")
        return 0
    if args.command == "create-super-admin":
        password = os.environ.get(args.password_env, "")
        if not password:
            pw1 = getpass.getpass("Enter SUPER_ADMIN password: ")
            pw2 = getpass.getpass("Confirm SUPER_ADMIN password: ")
            if pw1 != pw2:
                print("Error: Passwords do not match.", file=sys.stderr)
                return 1
            password = pw1

        try:
            user = create_super_admin(
                username=args.username,
                email=args.email,
                full_name=args.full_name,
                password=password,
            )
            print(f"Created SUPER_ADMIN '{user.username}' (id={user.id}, verified={user.is_verified}).")
            return 0
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
