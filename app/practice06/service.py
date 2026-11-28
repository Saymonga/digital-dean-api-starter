
"""Transactional Practice 6 business logic with Practice 7 grade auditing."""
import sqlite3
from pathlib import Path

from app.db.connection import open_database, write_transaction
from app.security.passwords import make_password_record, verify_password
from app.schemas.user_account import UserCreate, UserPublic
from app.practice07.context import audit_for_actor
from app.practice07.database import open_audited_database
from app.practice07.hooks import emit_domain

from .models import (
    Principal, Role, Me, CourseInput, CoursePublic,
    GradeCreate, GradeChange, GradePublic, EnrollmentPublic,
)
from .policy import AuthenticationRequired, Forbidden, NotFound, Conflict


ROLE_NAMES = {role.value: role for role in Role}


class DeanService:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    @staticmethod
    def _public_user(row):
        return UserPublic(
            id=row["id"], name=row["name"], email=row["email"],
            login=row["login"], status_id=row["status_id"],
        )

    @staticmethod
    def _public_course(row):
        return CoursePublic(id=row["id"], name=row["name"])

    @staticmethod
    def _public_grade(row):
        return GradePublic(
            student_id=row["student_id"], teacher_id=row["teacher_id"],
            course_id=row["course_id"], grade=row["grade"],
        )

    @staticmethod
    def _principal_in(con, user_id):
        row = con.execute(
            'SELECT id, status_id FROM "user" WHERE id = ?', (user_id,)
        ).fetchone()
        if row is None or row["status_id"] != 1:
            raise AuthenticationRequired()

        roles = con.execute(
            """
            SELECT r.name
            FROM user_role ur JOIN role r ON r.id = ur.role_id
            WHERE ur.user_id = ?
            """,
            (user_id,),
        ).fetchall()

        if len(roles) != 1 or roles[0]["name"] not in ROLE_NAMES:
            raise Forbidden()

        return Principal(id=row["id"], role=ROLE_NAMES[roles[0]["name"]])

    def _require(self, con, actor_id, *roles):
        actor = self._principal_in(con, actor_id)
        if roles and actor.role not in roles:
            raise Forbidden()
        return actor

    @staticmethod
    def _target_role(con, user_id, expected):
        rows = con.execute(
            """
            SELECT u.id, u.status_id, r.name
            FROM "user" u
            LEFT JOIN user_role ur ON ur.user_id = u.id
            LEFT JOIN role r ON r.id = ur.role_id
            WHERE u.id = ?
            """,
            (user_id,),
        ).fetchall()

        if not rows:
            raise NotFound()
        if len(rows) != 1 or rows[0]["name"] != expected:
            raise Conflict()
        if rows[0]["status_id"] != 1:
            raise Conflict()
        return rows[0]

    @staticmethod
    def _course(con, course_id):
        row = con.execute(
            "SELECT id, name FROM course WHERE id = ?", (course_id,)
        ).fetchone()
        if row is None:
            raise NotFound()
        return row

    @staticmethod
    def _teacher_assigned(con, course_id, teacher_id):
        return con.execute(
            """
            SELECT 1 FROM course_teacher
            WHERE course_id = ? AND teacher_id = ?
            """,
            (course_id, teacher_id),
        ).fetchone() is not None

    @staticmethod
    def _student_enrolled(con, course_id, student_id):
        return con.execute(
            """
            SELECT 1 FROM course_student
            WHERE course_id = ? AND student_id = ?
            """,
            (course_id, student_id),
        ).fetchone() is not None

    @staticmethod
    def _enrollment(course_id, user_id, role):
        return EnrollmentPublic(
            course_id=course_id, user_id=user_id, role=role
        )

    def authenticate(self, login: str, password: str) -> int:
        with open_database(self.database_path) as con:
            row = con.execute(
                """
                SELECT id, password, salt, status_id
                FROM "user" WHERE login = ?
                """,
                (login,),
            ).fetchone()

        if row is None or row["status_id"] != 1:
            raise AuthenticationRequired()

        if not verify_password(password, row["password"], row["salt"]):
            raise AuthenticationRequired()

        return row["id"]

    def principal(self, user_id: int) -> Principal:
        with open_database(self.database_path) as con:
            return self._principal_in(con, user_id)

    def me(self, actor_id: int) -> Me:
        with open_database(self.database_path) as con:
            actor = self._principal_in(con, actor_id)
            row = con.execute(
                'SELECT id, login FROM "user" WHERE id = ?', (actor_id,)
            ).fetchone()
            return Me(
                id=row["id"], login=row["login"],
                role=actor.role, status_id=1,
            )

    def list_users(self, actor_id: int, limit: int, offset: int):
        with open_database(self.database_path) as con:
            self._require(con, actor_id, Role.ADMIN)
            rows = con.execute(
                """
                SELECT id, name, email, login, status_id
                FROM "user" ORDER BY id LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
            return [self._public_user(row) for row in rows]

    def get_user(self, actor_id: int, user_id: int):
        with open_database(self.database_path) as con:
            self._require(con, actor_id, Role.ADMIN)
            row = con.execute(
                """
                SELECT id, name, email, login, status_id
                FROM "user" WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if row is None:
                raise NotFound()
            return self._public_user(row)

    def create_user(self, actor_id: int, data: UserCreate):
        password_record, salt = make_password_record(
            data.password.get_secret_value()
        )
        try:
            with open_database(self.database_path) as con:
                with write_transaction(con):
                    self._require(con, actor_id, Role.ADMIN)
                    cursor = con.execute(
                        """
                        INSERT INTO "user"
                            (name, email, login, password, salt, status_id)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            data.name, str(data.email).casefold(),
                            data.login, password_record, salt, data.status_id,
                        ),
                    )
                    row = con.execute(
                        """
                        SELECT id, name, email, login, status_id
                        FROM "user" WHERE id = ?
                        """,
                        (cursor.lastrowid,),
                    ).fetchone()
                    return self._public_user(row)
        except sqlite3.IntegrityError as exc:
            if "unique" in str(exc).lower():
                raise Conflict() from exc
            raise

    def set_status(self, actor_id: int, user_id: int, status_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.ADMIN)
                cursor = con.execute(
                    'UPDATE "user" SET status_id = ? WHERE id = ?',
                    (status_id, user_id),
                )
                if cursor.rowcount == 0:
                    raise NotFound()
                row = con.execute(
                    """
                    SELECT id, name, email, login, status_id
                    FROM "user" WHERE id = ?
                    """,
                    (user_id,),
                ).fetchone()
                return self._public_user(row)

    def list_courses(self, actor_id: int, limit: int, offset: int):
        with open_database(self.database_path) as con:
            actor = self._principal_in(con, actor_id)

            if actor.role == Role.MANAGER:
                sql = "SELECT c.id, c.name FROM course c"
                params = ()
            elif actor.role == Role.TEACHER:
                sql = """
                    SELECT c.id, c.name FROM course c
                    JOIN course_teacher ct ON ct.course_id = c.id
                    WHERE ct.teacher_id = ?
                """
                params = (actor_id,)
            elif actor.role == Role.STUDENT:
                sql = """
                    SELECT c.id, c.name FROM course c
                    JOIN course_student cs ON cs.course_id = c.id
                    WHERE cs.student_id = ?
                """
                params = (actor_id,)
            else:
                raise Forbidden()

            rows = con.execute(
                sql + " ORDER BY c.id LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            return [self._public_course(row) for row in rows]

    def get_course(self, actor_id: int, course_id: int):
        with open_database(self.database_path) as con:
            actor = self._principal_in(con, actor_id)
            if actor.role == Role.MANAGER:
                row = con.execute(
                    "SELECT id, name FROM course WHERE id = ?",
                    (course_id,),
                ).fetchone()
            elif actor.role == Role.TEACHER:
                row = con.execute(
                    """
                    SELECT c.id, c.name FROM course c
                    JOIN course_teacher ct ON ct.course_id = c.id
                    WHERE c.id = ? AND ct.teacher_id = ?
                    """,
                    (course_id, actor_id),
                ).fetchone()
            elif actor.role == Role.STUDENT:
                row = con.execute(
                    """
                    SELECT c.id, c.name FROM course c
                    JOIN course_student cs ON cs.course_id = c.id
                    WHERE c.id = ? AND cs.student_id = ?
                    """,
                    (course_id, actor_id),
                ).fetchone()
            else:
                raise Forbidden()

            if row is None:
                raise NotFound()
            return self._public_course(row)

    def create_course(self, actor_id: int, data: CourseInput):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                cursor = con.execute(
                    "INSERT INTO course(name) VALUES (?)", (data.name,)
                )
                return CoursePublic(id=cursor.lastrowid, name=data.name)

    def update_course(self, actor_id: int, course_id: int, data: CourseInput):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                cursor = con.execute(
                    "UPDATE course SET name = ? WHERE id = ?",
                    (data.name, course_id),
                )
                if cursor.rowcount == 0:
                    raise NotFound()
                return CoursePublic(id=course_id, name=data.name)

    def delete_course(self, actor_id: int, course_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                self._course(con, course_id)
                has_grades = con.execute(
                    "SELECT 1 FROM grade WHERE course_id = ? LIMIT 1",
                    (course_id,),
                ).fetchone()
                if has_grades:
                    raise Conflict()
                con.execute(
                    "DELETE FROM course_teacher WHERE course_id = ?",
                    (course_id,),
                )
                con.execute(
                    "DELETE FROM course_student WHERE course_id = ?",
                    (course_id,),
                )
                con.execute("DELETE FROM course WHERE id = ?", (course_id,))

    def assign_teacher(self, actor_id: int, course_id: int, user_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                self._course(con, course_id)

                target = con.execute(
                    """
                    SELECT u.id, u.status_id, r.name AS role_name
                    FROM "user" u
                    LEFT JOIN user_role ur ON ur.user_id = u.id
                    LEFT JOIN role r ON r.id = ur.role_id
                    WHERE u.id = ?
                    """,
                    (user_id,),
                ).fetchone()

                if target is None:
                    raise NotFound()
                if target["role_name"] != "teacher":
                    raise Conflict()
                if target["status_id"] != 1:
                    raise Conflict()

                con.execute(
                    """
                    INSERT OR IGNORE INTO course_teacher(course_id, teacher_id)
                    VALUES (?, ?)
                    """,
                    (course_id, user_id),
                )
                return self._enrollment(course_id, user_id, "teacher")

    def remove_teacher(self, actor_id: int, course_id: int, user_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                self._course(con, course_id)
                con.execute(
                    """
                    DELETE FROM course_teacher
                    WHERE course_id = ? AND teacher_id = ?
                    """,
                    (course_id, user_id),
                )

    def enroll_student(self, actor_id: int, course_id: int, user_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                actor = self._principal_in(con, actor_id)
                self._course(con, course_id)

                if actor.role == Role.MANAGER:
                    pass
                elif actor.role == Role.TEACHER:
                    if not self._teacher_assigned(con, course_id, actor_id):
                        raise NotFound()
                else:
                    raise Forbidden()

                self._target_role(con, user_id, "student")
                con.execute(
                    """
                    INSERT OR IGNORE INTO course_student(course_id, student_id)
                    VALUES (?, ?)
                    """,
                    (course_id, user_id),
                )
                return self._enrollment(course_id, user_id, "student")

    def withdraw_student(self, actor_id: int, course_id: int, user_id: int):
        with open_database(self.database_path) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.MANAGER)
                self._course(con, course_id)
                con.execute(
                    """
                    DELETE FROM course_student
                    WHERE course_id = ? AND student_id = ?
                    """,
                    (course_id, user_id),
                )

    def list_grades(self, actor_id: int, course_id: int, limit: int, offset: int):
        with open_database(self.database_path) as con:
            actor = self._principal_in(con, actor_id)
            self._course(con, course_id)

            if actor.role == Role.MANAGER:
                where = "course_id = ?"
                params = (course_id,)
            elif actor.role == Role.TEACHER:
                if not self._teacher_assigned(con, course_id, actor_id):
                    raise NotFound()
                where = "course_id = ? AND teacher_id = ?"
                params = (course_id, actor_id)
            else:
                raise Forbidden()

            rows = con.execute(
                f"""
                SELECT student_id, teacher_id, course_id, grade
                FROM grade WHERE {where}
                ORDER BY student_id LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
            return [self._public_grade(row) for row in rows]

    def create_grade(self, actor_id: int, course_id: int, data: GradeCreate):
        try:
            context = audit_for_actor(actor_id)
            with open_audited_database(self.database_path, context) as con:
                with write_transaction(con):
                    self._require(con, actor_id, Role.TEACHER)
                    self._course(con, course_id)

                    if not self._teacher_assigned(con, course_id, actor_id):
                        raise NotFound()

                    self._target_role(con, data.student_id, "student")

                    if not self._student_enrolled(con, course_id, data.student_id):
                        raise Conflict()

                    con.execute(
                        """
                        INSERT INTO grade(student_id, teacher_id, course_id, grade)
                        VALUES (?, ?, ?, ?)
                        """,
                        (data.student_id, actor_id, course_id, data.grade),
                    )

            result = GradePublic(
                student_id=data.student_id,
                teacher_id=actor_id,
                course_id=course_id,
                grade=data.grade,
            )
            emit_domain(
                "grade.created", "success",
                course_id=course_id,
                student_id=data.student_id,
                committed=True,
            )
            return result

        except sqlite3.IntegrityError as exc:
            if "unique" in str(exc).lower() or "primary key" in str(exc).lower():
                raise Conflict() from exc
            raise

    def update_grade(
        self, actor_id: int, course_id: int, student_id: int,
        data: GradeChange,
    ):
        context = audit_for_actor(actor_id)

        with open_audited_database(self.database_path, context) as con:
            with write_transaction(con):
                self._require(con, actor_id, Role.TEACHER)
                self._course(con, course_id)

                if not self._teacher_assigned(con, course_id, actor_id):
                    raise NotFound()

                if not self._student_enrolled(con, course_id, student_id):
                    raise NotFound()

                row = con.execute(
                    """
                    SELECT grade FROM grade
                    WHERE course_id = ? AND student_id = ? AND teacher_id = ?
                    """,
                    (course_id, student_id, actor_id),
                ).fetchone()

                if row is None:
                    raise NotFound()

                unchanged = row["grade"] == data.grade

                if not unchanged:
                    con.execute(
                        """
                        UPDATE grade SET grade = ?
                        WHERE course_id = ? AND student_id = ? AND teacher_id = ?
                        """,
                        (data.grade, course_id, student_id, actor_id),
                    )

        emit_domain(
            "grade.unchanged" if unchanged else "grade.updated",
            "success",
            course_id=course_id,
            student_id=student_id,
            committed=not unchanged,
        )

        return GradePublic(
            student_id=student_id,
            teacher_id=actor_id,
            course_id=course_id,
            grade=data.grade,
        )

    def own_grades(self, actor_id: int, limit: int, offset: int):
        with open_database(self.database_path) as con:
            self._require(con, actor_id, Role.STUDENT)
            rows = con.execute(
                """
                SELECT student_id, teacher_id, course_id, grade
                FROM grade WHERE student_id = ?
                ORDER BY course_id LIMIT ? OFFSET ?
                """,
                (actor_id, limit, offset),
            ).fetchall()
            return [self._public_grade(row) for row in rows]
