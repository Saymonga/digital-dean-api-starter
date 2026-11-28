
"""Trusted LOCAL provisioning utility for synthetic lab accounts."""
import argparse
import sqlite3
from getpass import getpass
from pathlib import Path

from app.db.connection import DB_PATH, open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record
from .models import Role


def create_local_account(path: Path, data: UserCreate, role: Role) -> UserPublic:
    """Atomically create an active synthetic user and assign exactly one role."""
    path = Path(path)

    if data.status_id != 1:
        raise ValueError("Local lab accounts must have active status")

    if not isinstance(role, Role):
        raise ValueError("Unsupported role")

    password_record, salt = make_password_record(
        data.password.get_secret_value()
    )

    try:
        with open_database(path) as con:
            with write_transaction(con):
                role_row = con.execute(
                    "SELECT id FROM role WHERE name = ?",
                    (role.value,),
                ).fetchone()

                if role_row is None:
                    raise ValueError("Requested role does not exist")

                cursor = con.execute(
                    """
                    INSERT INTO "user"
                        (name, email, login, password, salt, status_id)
                    VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    (
                        data.name,
                        str(data.email).casefold(),
                        data.login,
                        password_record,
                        salt,
                    ),
                )

                user_id = cursor.lastrowid

                con.execute(
                    """
                    INSERT INTO user_role (user_id, role_id)
                    VALUES (?, ?)
                    """,
                    (user_id, role_row["id"]),
                )

                row = con.execute(
                    """
                    SELECT id, name, email, login, status_id
                    FROM "user"
                    WHERE id = ?
                    """,
                    (user_id,),
                ).fetchone()

                return UserPublic(
                    id=row["id"],
                    name=row["name"],
                    email=row["email"],
                    login=row["login"],
                    status_id=row["status_id"],
                )

    except sqlite3.IntegrityError as exc:
        if "unique" in str(exc).lower():
            raise ValueError("Login or email already exists") from exc
        raise


def assign_local_role(path: Path, user_id: int, role: Role) -> None:
    """Atomically replace only the selected user's role association."""
    path = Path(path)

    if type(user_id) is not int or user_id <= 0:
        raise ValueError("User id must be a positive integer")

    if not isinstance(role, Role):
        raise ValueError("Unsupported role")

    with open_database(path) as con:
        with write_transaction(con):
            role_row = con.execute(
                "SELECT id FROM role WHERE name = ?",
                (role.value,),
            ).fetchone()

            if role_row is None:
                raise ValueError("Requested role does not exist")

            user_row = con.execute(
                'SELECT id FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()

            if user_row is None:
                raise ValueError("User does not exist")

            con.execute(
                "DELETE FROM user_role WHERE user_id = ?",
                (user_id,),
            )

            con.execute(
                """
                INSERT INTO user_role (user_id, role_id)
                VALUES (?, ?)
                """,
                (user_id, role_row["id"]),
            )


def main():
    parser = argparse.ArgumentParser(
        description="LOCAL synthetic-account provisioning"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create")
    create.add_argument("--login", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--email", required=True)
    create.add_argument(
        "--role",
        required=True,
        choices=[r.value for r in Role],
    )

    assign = commands.add_parser("assign-role")
    assign.add_argument("--user-id", type=int, required=True)
    assign.add_argument(
        "--role",
        required=True,
        choices=[r.value for r in Role],
    )

    args = parser.parse_args()

    if args.command == "create":
        password = getpass("Synthetic account password: ")
        if password != getpass("Repeat password: "):
            parser.error("password confirmation mismatch")

        data = UserCreate(
            name=args.name,
            email=args.email,
            login=args.login,
            password=password,
            status_id=1,
        )

        result = create_local_account(
            DB_PATH,
            data,
            Role(args.role),
        )
        print(f"Created synthetic account id={result.id}")

    else:
        if args.user_id <= 0:
            parser.error("user id must be positive")

        assign_local_role(
            DB_PATH,
            args.user_id,
            Role(args.role),
        )
        print("Local role assignment completed")


if __name__ == "__main__":
    main()
