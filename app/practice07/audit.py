
"""Atomic additive migration and five grade-audit triggers."""
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction


TABLE_SQL = """CREATE TABLE IF NOT EXISTS grade_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL CHECK(actor_id > 0),
    occurred_at TEXT NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN ('INSERT','UPDATE','DELETE')),
    request_id TEXT NOT NULL,
    old_values TEXT,
    new_values TEXT,
    CHECK((operation='INSERT' AND old_values IS NULL AND new_values IS NOT NULL)
       OR (operation='UPDATE' AND old_values IS NOT NULL AND new_values IS NOT NULL)
       OR (operation='DELETE' AND old_values IS NOT NULL AND new_values IS NULL))
)"""

TRIGGER_NAMES = {
    "p07_grade_insert",
    "p07_grade_update",
    "p07_grade_delete",
    "p07_audit_no_update",
    "p07_audit_no_delete",
}


def trigger_statements() -> tuple[str, ...]:
    actor_check = """
        SELECT CASE
            WHEN NOT EXISTS (
                SELECT 1 FROM "user"
                WHERE id = p07_actor_id() AND status_id = 1
            )
            THEN RAISE(ABORT, 'active audit actor required')
        END;
    """

    return (
        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_insert
        AFTER INSERT ON grade
        BEGIN
            {actor_check}
            INSERT INTO grade_audit
                (actor_id, occurred_at, operation, request_id,
                 old_values, new_values)
            VALUES (
                p07_actor_id(), p07_now(), 'INSERT', p07_request_id(),
                NULL,
                p07_snapshot(
                    NEW.student_id, NEW.teacher_id, NEW.course_id, NEW.grade
                )
            );
        END
        """,
        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_update
        AFTER UPDATE ON grade
        WHEN OLD.student_id IS NOT NEW.student_id
          OR OLD.teacher_id IS NOT NEW.teacher_id
          OR OLD.course_id IS NOT NEW.course_id
          OR OLD.grade IS NOT NEW.grade
        BEGIN
            {actor_check}
            INSERT INTO grade_audit
                (actor_id, occurred_at, operation, request_id,
                 old_values, new_values)
            VALUES (
                p07_actor_id(), p07_now(), 'UPDATE', p07_request_id(),
                p07_snapshot(
                    OLD.student_id, OLD.teacher_id, OLD.course_id, OLD.grade
                ),
                p07_snapshot(
                    NEW.student_id, NEW.teacher_id, NEW.course_id, NEW.grade
                )
            );
        END
        """,
        f"""
        CREATE TRIGGER IF NOT EXISTS p07_grade_delete
        AFTER DELETE ON grade
        BEGIN
            {actor_check}
            INSERT INTO grade_audit
                (actor_id, occurred_at, operation, request_id,
                 old_values, new_values)
            VALUES (
                p07_actor_id(), p07_now(), 'DELETE', p07_request_id(),
                p07_snapshot(
                    OLD.student_id, OLD.teacher_id, OLD.course_id, OLD.grade
                ),
                NULL
            );
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS p07_audit_no_update
        BEFORE UPDATE ON grade_audit
        BEGIN
            SELECT RAISE(ABORT, 'audit history is append only');
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS p07_audit_no_delete
        BEFORE DELETE ON grade_audit
        BEGIN
            SELECT RAISE(ABORT, 'audit history is append only');
        END
        """,
    )


def _normalize(sql: str) -> str:
    value = " ".join(sql.lower().split()).rstrip(";")
    return value.replace(
        "create trigger if not exists ",
        "create trigger ",
    )


def _require_p6_schema(con: sqlite3.Connection) -> None:
    required = {
        "user": {"id", "status_id"},
        "status": {"id"},
        "grade": {"student_id", "teacher_id", "course_id", "grade"},
    }

    for table, expected in required.items():
        rows = con.execute(f'PRAGMA table_info("{table}")').fetchall()
        actual = {row["name"] for row in rows}
        if not expected.issubset(actual):
            raise sqlite3.DatabaseError(
                f"incomplete P6 schema: {table}"
            )

    if con.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise sqlite3.DatabaseError("foreign key check failed")


def _verify_objects(con: sqlite3.Connection) -> None:
    columns = {
        row["name"]
        for row in con.execute(
            "PRAGMA table_info(grade_audit)"
        ).fetchall()
    }

    expected_columns = {
        "id",
        "actor_id",
        "occurred_at",
        "operation",
        "request_id",
        "old_values",
        "new_values",
    }

    if columns != expected_columns:
        raise sqlite3.DatabaseError("invalid grade_audit schema")

    for statement in trigger_statements():
        name = (
            statement.split("TRIGGER IF NOT EXISTS ", 1)[1]
            .split()[0]
        )

        row = con.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type='trigger' AND name=?",
            (name,),
        ).fetchone()

        if row is None or _normalize(row["sql"]) != _normalize(statement):
            raise sqlite3.DatabaseError(
                f"invalid audit trigger: {name}"
            )

    index = con.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='index' AND name='ix_p07_audit_request'"
    ).fetchone()

    if index is None:
        raise sqlite3.DatabaseError("missing audit request index")

    indexed_columns = [
        row["name"]
        for row in con.execute(
            "PRAGMA index_info(ix_p07_audit_request)"
        ).fetchall()
    ]

    if indexed_columns != ["request_id"]:
        raise sqlite3.DatabaseError("invalid audit request index")


def migrate_database(path: Path = DB_PATH) -> None:
    path = Path(path)

    with open_database(path) as con:
        with write_transaction(con):
            _require_p6_schema(con)

            con.execute(TABLE_SQL)

            con.execute(
                "CREATE INDEX IF NOT EXISTS ix_p07_audit_request "
                "ON grade_audit(request_id)"
            )

            for statement in trigger_statements():
                con.execute(statement)

            _verify_objects(con)


if __name__ == "__main__":
    migrate_database()
    print("Practical 7 audit migration completed")
