
"""Atomic, repeatable additive migration from the completed practice 5 DB."""
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction


STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS course_teacher (
        course_id INTEGER NOT NULL,
        teacher_id INTEGER NOT NULL,
        PRIMARY KEY (course_id,teacher_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (teacher_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    """CREATE TABLE IF NOT EXISTS course_student (
        course_id INTEGER NOT NULL,
        student_id INTEGER NOT NULL,
        PRIMARY KEY (course_id,student_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_p06_user_one_role ON user_role(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_teacher ON course_teacher(teacher_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_student ON course_student(student_id)",
)

REQUIRED_TABLES = {
    "user",
    "role",
    "status",
    "user_role",
    "course",
    "grade",
}

EXPECTED_ROLES = (
    (1, "admin"),
    (2, "manager"),
    (3, "teacher"),
    (4, "student"),
)

EXPECTED_STATUSES = (
    (0, "inactive"),
    (1, "active"),
    (2, "blocked"),
)


def _require_legacy_schema(connection: sqlite3.Connection) -> None:
    """Reject missing or incompatible practice 5 lookup/schema state."""
    tables = {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }

    missing = REQUIRED_TABLES - tables
    if missing:
        raise ValueError(
            f"Practice 5 schema is incomplete: {', '.join(sorted(missing))}"
        )

    roles = tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT id, name FROM role ORDER BY id"
        ).fetchall()
    )
    statuses = tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT id, name FROM status ORDER BY id"
        ).fetchall()
    )

    if roles != EXPECTED_ROLES:
        raise ValueError("Role lookup data does not match required values")

    if statuses != EXPECTED_STATUSES:
        raise ValueError("Status lookup data does not match required values")

    duplicates = connection.execute(
        """
        SELECT user_id
        FROM user_role
        GROUP BY user_id
        HAVING COUNT(*) > 1
        LIMIT 1
        """
    ).fetchone()

    if duplicates is not None:
        raise ValueError("Existing users have multiple roles")

    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise ValueError("Existing database contains foreign key violations")


def migrate_database(path: Path = DB_PATH) -> None:
    """Apply the additive migration atomically without changing legacy data."""
    path = Path(path)

    # Do not let sqlite3 create a new, empty database for a wrong path.
    if not path.is_file():
        raise ValueError("Practice 5 database file does not exist")

    with open_database(path) as connection:
        with write_transaction(connection):
            _require_legacy_schema(connection)

            for statement in STATEMENTS:
                connection.execute(statement)

            # Verify the resulting schema and constraints before COMMIT.
            _require_legacy_schema(connection)

            created_tables = {
                row["name"]
                for row in connection.execute(
                    """
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'table'
                    """
                ).fetchall()
            }

            if not {"course_teacher", "course_student"} <= created_tables:
                raise RuntimeError("Practice 6 relationship tables were not created")

            indexes = {
                row["name"]
                for row in connection.execute(
                    """
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'index'
                    """
                ).fetchall()
            }

            required_indexes = {
                "ux_p06_user_one_role",
                "ix_p06_teacher",
                "ix_p06_student",
            }

            if not required_indexes <= indexes:
                raise RuntimeError("Practice 6 indexes were not created")


if __name__ == "__main__":
    migrate_database()
    print("Practice 6 migration completed")
