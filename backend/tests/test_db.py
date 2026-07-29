from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.app.db import MIGRATIONS, connect, run_migrations


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    database_path = tmp_path / "test.sqlite3"

    assert run_migrations(database_path) == 12
    assert run_migrations(database_path) == 12

    with connect(database_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) AS count FROM schema_migrations"
        ).fetchone()["count"]
        assert count == 12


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
    assert run_migrations(database_path) == 12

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
                    'static_evidence', 'risk_snapshots', 'findings',
                    'finding_reviews', 'indicator_entities',
                    'indicator_observations', 'indicator_reviews',
                    'report_versions', 'report_samples', 'report_files',
                    'sandbox_profiles', 'sandbox_readiness_runs',
                    'sandbox_readiness_checks', 'dynamic_runs',
                    'dynamic_collectors', 'dynamic_events',
                    'dynamic_artifacts', 'guided_sessions',
                    'guided_actions', 'guided_events',
                    'guided_artifacts', 'guided_bookmarks',
                    'graph_nodes', 'graph_relationships',
                    'graph_relationship_sources',
                    'graph_relationship_reviews'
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
        "risk_snapshots",
        "findings",
        "finding_reviews",
        "indicator_entities",
        "indicator_observations",
        "indicator_reviews",
        "report_versions",
        "report_samples",
        "report_files",
        "sandbox_profiles",
        "sandbox_readiness_runs",
        "sandbox_readiness_checks",
        "dynamic_runs",
        "dynamic_collectors",
        "dynamic_events",
        "dynamic_artifacts",
        "guided_sessions",
        "guided_actions",
        "guided_events",
        "guided_artifacts",
        "guided_bookmarks",
        "graph_nodes",
        "graph_relationships",
        "graph_relationship_sources",
        "graph_relationship_reviews",
    }


def test_advanced_evidence_migration_preserves_core_rows(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "phase04.sqlite3"
    run_migrations(database_path, MIGRATIONS[:4])

    with connect(database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, case_status,
                evidence_path, created_at, updated_at
            )
            VALUES (
                'case-1', 'CASE-1', 'Migration case', 'Officer',
                'active', 'evidence', '2026-01-01', '2026-01-01'
            )
            """
        )
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, created_at
            )
            VALUES (
                'sample-1', 'case-1', 'sample.apk', ?, 'completed',
                'not_started', 'not_available', '2026-01-01'
            )
            """,
            ("a" * 64,),
        )
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, tool_name,
                previous_sample_status, created_at
            )
            VALUES (
                'job-1', 'sample-1', 'completed', 100, 'Complete',
                'Androguard', 'not_started', '2026-01-01'
            )
            """
        )
        connection.execute(
            """
            INSERT INTO analysis_artifacts (
                id, job_id, sample_id, artifact_type, tool_name,
                tool_version, evidence_path, sha256, file_size, created_at
            )
            VALUES (
                'artifact-1', 'job-1', 'sample-1', 'normalized_result',
                'Androguard', '4.1.4', 'result.json', ?, 10, '2026-01-01'
            )
            """,
            ("b" * 64,),
        )
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label,
                source_artifact_id, tool_name, tool_version, created_at
            )
            VALUES (
                'evidence-1', 'job-1', 'sample-1', 'identity',
                'package_name', 'Package', '"org.example"',
                'Found in APK', 'artifact-1', 'Androguard',
                '4.1.4', '2026-01-01'
            )
            """
        )

    assert run_migrations(database_path) == 12

    with connect(database_path) as connection:
        preserved = connection.execute(
            "SELECT claim_label FROM static_evidence WHERE id = 'evidence-1'"
        ).fetchone()
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label,
                source_artifact_id, tool_name, tool_version, created_at
            )
            VALUES (
                'evidence-2', 'job-1', 'sample-1', 'code_finding',
                'dynamic_loading', 'Dynamic loading', '{}',
                'Suspected capability', 'artifact-1', 'Androguard',
                '4.1.4', '2026-01-01'
            )
            """
        )

    assert preserved["claim_label"] == "Found in APK"
