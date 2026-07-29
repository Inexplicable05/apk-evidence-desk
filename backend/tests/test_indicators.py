from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.indicators import (
    IndicatorReviewError,
    list_indicators,
    normalize_indicator,
    review_indicator,
)
from backend.app.main import create_app


def _settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "indicators.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _seed_indicators(settings: Settings) -> None:
    timestamp = datetime.now(UTC).isoformat()
    with connect(settings.database_path) as connection:
        for index, case_status in ((1, "active"), (2, "active")):
            connection.execute(
                """
                INSERT INTO cases (
                    id, case_number, title, officer_name, case_status,
                    evidence_path, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"case-{index}",
                    f"CYBER-IOC-00{index}",
                    f"Indicator case {index}",
                    f"Officer {index}",
                    case_status,
                    str(settings.evidence_directory),
                    timestamp,
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO samples (
                    id, case_id, apk_filename, sha256, static_status,
                    dynamic_status, report_status, created_at
                )
                VALUES (?, ?, ?, ?, 'completed', 'not_started',
                        'not_available', ?)
                """,
                (
                    f"sample-{index}",
                    f"case-{index}",
                    f"sample-{index}.apk",
                    str(index) * 64,
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO static_analysis_jobs (
                    id, sample_id, status, progress, message, tool_name,
                    tool_version, previous_sample_status, created_at,
                    started_at, completed_at
                )
                VALUES (?, ?, 'completed', 100, 'Complete', 'Androguard',
                        '4.1.4', 'not_started', ?, ?, ?)
                """,
                (
                    f"job-{index}",
                    f"sample-{index}",
                    timestamp,
                    timestamp,
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO analysis_artifacts (
                    id, job_id, sample_id, artifact_type, tool_name,
                    tool_version, evidence_path, sha256, file_size, created_at
                )
                VALUES (?, ?, ?, 'advanced_source_index', 'Androguard',
                        '4.1.4', ?, ?, 100, ?)
                """,
                (
                    f"artifact-{index}",
                    f"job-{index}",
                    f"sample-{index}",
                    f"source-{index}.json",
                    str(index + 2) * 64,
                    timestamp,
                ),
            )

        evidence = [
            (
                "domain-1",
                "job-1",
                "sample-1",
                "domain",
                {
                    "type": "Domain",
                    "value": "Shared.Example.ORG",
                    "sources": ["classes.dex"],
                    "occurrences": 2,
                },
                "artifact-1",
            ),
            (
                "domain-2",
                "job-2",
                "sample-2",
                "domain",
                {
                    "type": "Domain",
                    "value": "shared.example.org",
                    "sources": ["res/values/strings.xml"],
                },
                "artifact-2",
            ),
            (
                "private-ip",
                "job-1",
                "sample-1",
                "ip_address",
                {
                    "type": "IP address",
                    "value": "192.168.1.5",
                    "sources": ["classes.dex"],
                },
                "artifact-1",
            ),
            (
                "sdk-domain",
                "job-1",
                "sample-1",
                "domain",
                {
                    "type": "Domain",
                    "value": "www.googleapis.com",
                    "sources": ["classes.dex"],
                },
                "artifact-1",
            ),
            (
                "secret-1",
                "job-1",
                "sample-1",
                "secret",
                {
                    "type": "Secret",
                    "value": "sk-****7890",
                    "sensitive": True,
                    "fingerprint": "f" * 64,
                    "sources": ["assets/config.json"],
                },
                "artifact-1",
            ),
        ]
        connection.executemany(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type, display_name,
                value_json, claim_label, source_artifact_id, tool_name,
                tool_version, created_at
            )
            VALUES (?, ?, ?, 'indicator', ?, 'Indicator', ?,
                    'Found in APK', ?, 'Androguard', '4.1.4', ?)
            """,
            [
                (
                    evidence_id,
                    job_id,
                    sample_id,
                    evidence_type,
                    json.dumps(value),
                    artifact_id,
                    timestamp,
                )
                for (
                    evidence_id,
                    job_id,
                    sample_id,
                    evidence_type,
                    value,
                    artifact_id,
                ) in evidence
            ],
        )
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type, display_name,
                value_json, claim_label, source_artifact_id, tool_name,
                tool_version, created_at
            )
            VALUES (
                'certificate-1', 'job-1', 'sample-1', 'signature',
                'certificate', 'Signing certificate', ?, 'Found in APK',
                'artifact-1', 'Androguard', '4.1.4', ?
            )
            """,
            (
                json.dumps({"sha256": "a" * 64}),
                timestamp,
            ),
        )


def test_normalization_marks_edge_cases_and_redacts_sensitive_urls() -> None:
    private_ip = normalize_indicator("IP address", "10.0.0.7")
    malformed_phone = normalize_indicator("Phone", "12")
    url = normalize_indicator(
        "URL",
        "HTTPS://User:pass@Example.org:443/path?token=secret&mode=1#part",
    )

    assert private_ip.validation_status == "private"
    assert malformed_phone.validation_status == "malformed"
    assert url.sensitive is True
    assert url.display_value == "[redacted]"
    assert "secret" not in url.normalized_value


def test_indicators_deduplicate_and_preserve_every_source(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _seed_indicators(settings)

    workspace = list_indicators(settings.database_path)
    shared = next(
        item
        for item in workspace["indicators"]
        if item["display_value"] == "shared.example.org"
    )
    private_ip = next(
        item
        for item in workspace["indicators"]
        if item["indicator_type"] == "ip_address"
    )
    sdk = next(
        item
        for item in workspace["indicators"]
        if item["display_value"] == "www.googleapis.com"
    )
    secret = next(
        item
        for item in workspace["indicators"]
        if item["indicator_type"] == "secret"
    )
    certificate = next(
        item
        for item in workspace["indicators"]
        if item["indicator_type"] == "certificate"
    )

    assert shared["sample_count"] == 2
    assert shared["case_count"] == 2
    assert {item["evidence_id"] for item in shared["observations"]} == {
        "domain-1",
        "domain-2",
    }
    assert shared["external_identity_status"] == "requires_legal_process"
    assert private_ip["validation_status"] == "private"
    assert sdk["validation_status"] == "third_party_sdk"
    assert secret["display_value"] == "[redacted]"
    assert secret["value_fingerprint"] == "f" * 64
    assert certificate["lead_category"] == "developer"
    assert certificate["observations"][0]["source_paths"] == [
        "Signing certificate"
    ]
    assert workspace["summary"]["correlated_count"] == 1


def test_newer_failed_analysis_retires_old_indicator_observations(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_indicators(settings)
    assert list_indicators(settings.database_path)["indicators"]
    timestamp = datetime.now(UTC).isoformat()
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, tool_name,
                previous_sample_status, created_at
            )
            VALUES (
                'job-new-failed', 'sample-1', 'failed', 10, 'Failed',
                'Androguard', 'completed', ?
            )
            """,
            (timestamp,),
        )
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, tool_name,
                previous_sample_status, created_at
            )
            VALUES (
                'job-new-failed-2', 'sample-2', 'failed', 10, 'Failed',
                'Androguard', 'completed', ?
            )
            """,
            (timestamp,),
        )

    workspace = list_indicators(settings.database_path)

    assert workspace["indicators"] == []
    assert workspace["samples"] == []


def test_case_specific_review_is_audited_and_archives_are_read_only(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_indicators(settings)
    shared = next(
        item
        for item in list_indicators(settings.database_path)["indicators"]
        if item["display_value"] == "shared.example.org"
    )

    review = review_indicator(
        settings.database_path,
        shared["id"],
        "case-1",
        "relevant",
        "Matches infrastructure in the complaint.",
    )
    workspace = list_indicators(settings.database_path)
    refreshed = next(
        item for item in workspace["indicators"] if item["id"] == shared["id"]
    )

    assert review["reviewed_by"] == "Officer 1"
    assert refreshed["reviews"] == [review]
    with connect(settings.database_path) as connection:
        action = connection.execute(
            """
            SELECT action FROM audit_log
            WHERE action = 'indicator_reviewed'
            """
        ).fetchone()
        connection.execute(
            "UPDATE cases SET case_status = 'archived' WHERE id = 'case-1'"
        )
    assert action["action"] == "indicator_reviewed"
    with pytest.raises(IndicatorReviewError, match="Archived cases"):
        review_indicator(
            settings.database_path,
            shared["id"],
            "case-1",
            "false_positive",
            None,
        )


def test_indicators_api_lists_and_reviews(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _seed_indicators(settings)

    with TestClient(create_app(settings)) as client:
        listed = client.get("/api/v1/indicators")
        indicator = next(
            item
            for item in listed.json()["indicators"]
            if item["display_value"] == "shared.example.org"
        )
        reviewed = client.post(
            f"/api/v1/indicators/{indicator['id']}/review",
            json={
                "case_id": "case-2",
                "disposition": "needs_expert",
                "note": "Confirm whether this is a shared service.",
            },
        )

    assert listed.status_code == 200
    assert reviewed.status_code == 200
    assert reviewed.json()["case_number"] == "CYBER-IOC-002"
