from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.app.db import MIGRATIONS, connect, run_migrations


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    database_path = tmp_path / "test.sqlite3"

    assert run_migrations(database_path) == 4
    assert run_migrations(database_path) == 4

    with connect(database_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) AS count FROM schema_migrations"
        ).fetchone()["count"]
        assert count == 4


def test_failed_migration_is_not_recorded(tmp_path: Path) -> None:
    database_path = tmp_path / "failed.sqlite3"

    def fail(connection: sqlite3.Connection) -> None:
        connection.execute("CREATE TABLE should_rollback (id INTEGER)")
        raise RuntimeError("migration failure")

    with pytest.raises(RuntimeError, match="migration failure"):
        run_migrations(database_path, ((1, "failure", fail),))

    with connect(database_path) as connection:
        migration_count = connection.execute(
            "SELECT COUNT(*) AS count FROM schema_migrations"
        ).fetchone()["count"]
        table_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM sqlite_master
            WHERE type = 'table' AND name = 'should_rollback'
            """
        ).fetchone()["count"]

    assert migration_count == 0
    assert table_count == 0


def test_partially_migrated_database_advances_safely(tmp_path: Path) -> None:
    database_path = tmp_path / "partial.sqlite3"

    assert run_migrations(database_path, MIGRATIONS[:1]) == 1
    assert run_migrations(database_path) == 4

    with connect(database_path) as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type = 'table' AND name IN (
                    'audit_log', 'cases', 'samples',
                    'supporting_evidence', 'chain_of_custody',
                    'static_analysis_jobs', 'analysis_artifacts',
                    'static_evidence'
                )
                """
            ).fetchall()
        }

    assert tables == {
        "audit_log",
        "cases",
        "samples",
        "supporting_evidence",
        "chain_of_custody",
        "static_analysis_jobs",
        "analysis_artifacts",
        "static_evidence",
    }
