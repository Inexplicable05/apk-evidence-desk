from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from .db import connect


def record_event(database_path: Path, action: str, detail: str) -> None:
    with connect(database_path) as connection:
        connection.execute(
            """
            INSERT INTO audit_log (occurred_at, action, detail)
            VALUES (?, ?, ?)
            """,
            (datetime.now(UTC).isoformat(), action, detail),
        )
