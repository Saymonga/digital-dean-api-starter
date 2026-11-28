
"""Local read-only inspection of grade audit history."""
import argparse
import json
import sqlite3
from pathlib import Path
from uuid import UUID

from app.db.connection import DB_PATH


def _valid_request_id(value: str) -> bool:
    try:
        parsed = UUID(value)
        return parsed.version == 4 and str(parsed) == value
    except (ValueError, TypeError, AttributeError):
        return False


def read_history(
    path: Path,
    *,
    request_id: str | None = None,
    limit: int = 100,
) -> list[dict]:
    """Read audit history using a read-only SQLite connection."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer from 1 to 100")

    if request_id is not None and not _valid_request_id(request_id):
        raise ValueError("request_id must be a canonical UUID4")

    path = Path(path).resolve()

    if not path.is_file():
        raise FileNotFoundError("audit database does not exist")

    uri = path.as_uri() + "?mode=ro"

    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row

    try:
        columns = (
            "id, actor_id, occurred_at, operation, request_id, "
            "old_values, new_values"
        )

        if request_id is None:
            sql = (
                f"SELECT {columns} FROM grade_audit "
                "ORDER BY id LIMIT ?"
            )
            params = (limit,)
        else:
            sql = (
                f"SELECT {columns} FROM grade_audit "
                "WHERE request_id = ? ORDER BY id LIMIT ?"
            )
            params = (request_id, limit)

        result = []

        for row in con.execute(sql, params):
            item = dict(row)

            for field in ("old_values", "new_values"):
                if item[field] is not None:
                    decoded = json.loads(item[field])
                    if not isinstance(decoded, dict):
                        raise sqlite3.DatabaseError(
                            "invalid audit snapshot"
                        )
                    item[field] = decoded

            result.append(item)

        return result

    finally:
        con.close()


def main():
    parser = argparse.ArgumentParser(
        description="Read local synthetic grade audit"
    )
    parser.add_argument("--database", type=Path, default=DB_PATH)
    parser.add_argument("--request-id")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()

    try:
        rows = read_history(
            args.database,
            request_id=args.request_id,
            limit=args.limit,
        )
    except Exception:
        parser.exit(1, "audit inspection failed\n")

    print(json.dumps(rows, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
