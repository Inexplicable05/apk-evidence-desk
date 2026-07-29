from __future__ import annotations

import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from zipfile import ZipFile

from fastapi.testclient import TestClient

from backend.app.advanced_static import extract_indicators, match_code_rules
from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.main import create_app
from backend.app.static_analysis import (
    StaticAnalysisManager,
    get_static_job,
)
from backend.app.static_worker import analyze

FIXTURE = (
    Path(__file__).parent / "fixtures" / "TestActivity_signed_both.apk"
)


def _settings(tmp_path: Path, timeout: int = 30) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "static.sqlite3",
        evidence_directory=tmp_path / "evidence",
        static_analysis_timeout_seconds=timeout,
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _insert_sample(
    settings: Settings, source: Path = FIXTURE
) -> tuple[str, Path]:
    case_id = "case-static"
    sample_id = "sample-static"
    case_directory = settings.evidence_directory / case_id
    apk_path = case_directory / "original" / "sample.apk"
    apk_path.parent.mkdir(parents=True)
    shutil.copy2(source, apk_path)
    timestamp = datetime.now(UTC).isoformat()
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, agency_unit,
                case_status, evidence_path, created_at, updated_at, archived_at
            )
            VALUES (
                ?, 'CYBER-STATIC-001', 'Static fixture', 'Officer Rao', NULL,
                'active', ?, ?, ?, NULL
            )
            """,
            (case_id, str(case_directory), timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, created_at, file_size,
                evidence_path
            )
            VALUES (
                ?, ?, 'TestActivity_signed_both.apk', ?, 'not_started',
                'not_started', 'not_available', ?, ?, ?
            )
            """,
            (
                sample_id,
                case_id,
                "a" * 64,
                timestamp,
                apk_path.stat().st_size,
                str(apk_path),
            ),
        )
    return sample_id, apk_path


def _wait_for_job(
    settings: Settings, job_id: str, timeout: float = 10
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = get_static_job(settings.database_path, job_id)
        if job["status"] in {
            "partial",
            "completed",
            "failed",
            "cancelled",
        }:
            return job
        time.sleep(0.03)
    raise AssertionError("Static-analysis job did not reach a terminal state.")


def test_worker_extracts_identity_components_and_certificate(
    tmp_path: Path,
) -> None:
    output = tmp_path / "worker-output"
    result = analyze(FIXTURE, output)

    assert result["tool"] == {"name": "Androguard", "version": "4.1.4"}
    assert result["identity"]["package_name"] == "tests.androguard"
    assert result["identity"]["main_activity"].endswith("TestActivity")
    assert result["signature"]["detected_schemes"]["v1"] is True
    assert result["signature"]["detected_schemes"]["v2"] is True
    assert len(result["signature"]["certificates"][0]["sha256"]) == 64
    assert result["components"][0]["claim_label"] == "Found in APK"
    assert result["advanced"]["inventory"]["entry_count"] == 10
    assert result["advanced"]["code_index"]["indexed_strings"] > 100
    assert result["advanced"]["adapters"][0]["status"] == "completed"
    assert all(
        finding["review_status"] == "Needs Expert Review"
        for finding in result["advanced"]["findings"]
    )
    assert (output / "manifest.xml").is_file()
    assert (output / "advanced-result.json").is_file()
    assert (output / "advanced-source-index.json").is_file()
    assert json.loads((output / "result.json").read_text())["identity"][
        "package_name"
    ] == "tests.androguard"


def test_manager_persists_partial_result_and_traceable_artifacts(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    sample_id, _ = _insert_sample(settings)
    manager = StaticAnalysisManager(settings)
    try:
        created = manager.create(sample_id)
        job = _wait_for_job(settings, created["id"])
    finally:
        manager.shutdown()

    assert job["status"] == "partial"
    assert "apksigner is unavailable" in job["partial_reason"]
    assert job["result"]["identity"]["package_name"] == "tests.androguard"
    with connect(settings.database_path) as connection:
        sample_status = connection.execute(
            "SELECT static_status FROM samples WHERE id = ?", (sample_id,)
        ).fetchone()["static_status"]
        artifacts = connection.execute(
            "SELECT * FROM analysis_artifacts WHERE job_id = ?",
            (job["id"],),
        ).fetchall()
        evidence = connection.execute(
            "SELECT * FROM static_evidence WHERE job_id = ?",
            (job["id"],),
        ).fetchall()

    assert sample_status == "partial"
    assert {item["artifact_type"] for item in artifacts} >= {
        "advanced_normalized_result",
        "advanced_source_index",
        "decoded_manifest",
        "normalized_result",
        "worker_log",
    }
    assert all(Path(item["evidence_path"]).is_file() for item in artifacts)
    assert {item["claim_label"] for item in evidence} <= {
        "Analysis coverage",
        "Analysis limitation",
        "Found in APK",
        "Found in code",
        "Requested by APK",
        "Suspected capability",
        "Suspected protection",
    }
    assert {item["category"] for item in evidence} >= {
        "advanced_inventory",
        "code_finding",
        "integrity",
        "tool_coverage",
    }


def test_advanced_indicators_are_deduplicated_and_secrets_are_redacted() -> None:
    access_key = "AKIA1234567890ABCDEF"
    strings = [
        {
            "value": "https://command.example.com:8443/check",
            "source": "classes.dex",
        },
        {
            "value": "https://command.example.com:8443/check",
            "source": "assets/config.json",
        },
        {"value": access_key, "source": "assets/config.json"},
        {
            "value": (
                "sha256="
                "0123456789abcdef0123456789abcdef"
                "0123456789abcdef0123456789abcdef"
            ),
            "source": "assets/checksums.txt",
        },
        {"value": "support +91 98765 43210", "source": "assets/help.txt"},
    ]

    indicators = extract_indicators(strings)
    url = next(item for item in indicators if item["type"] == "URL")
    secret = next(item for item in indicators if item["type"] == "Secret")
    file_hash = next(item for item in indicators if item["type"] == "Hash")
    phone = next(item for item in indicators if item["type"] == "Phone")

    assert url["occurrences"] == 2
    assert url["sources"] == ["classes.dex", "assets/config.json"]
    assert secret["value"] != access_key
    assert secret["fingerprint"] == (
        "743554670c6065b3f7f13ac4f07e392f977b3556ceb74574"
        "11633c454bcbece8"
    )
    assert secret["review_status"] == "Needs Expert Review"
    assert len(file_hash["value"]) == 64
    assert phone["value"] == "+91 98765 43210"


def test_advanced_code_matches_are_not_presented_as_runtime_facts() -> None:
    findings = match_code_rules(
        [
            {
                "value": "Ldalvik/system/DexClassLoader;",
                "source": "classes.dex",
            }
        ],
        [],
    )

    assert findings[0]["id"] == "dynamic_code_loading"
    assert findings[0]["claim_label"] == "Suspected capability"
    assert findings[0]["review_status"] == "Needs Expert Review"


def test_running_job_can_be_cancelled_and_retried(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    sample_id, _ = _insert_sample(settings)
    sleeping_command = lambda _apk, _output: [
        sys.executable,
        "-c",
        "import time; time.sleep(30)",
    ]
    manager = StaticAnalysisManager(settings, command_builder=sleeping_command)
    try:
        created = manager.create(sample_id)
        manager.cancel(created["id"])
        cancelled = _wait_for_job(settings, created["id"])
        retried = manager.retry(created["id"])
        manager.cancel(retried["id"])
        retried_terminal = _wait_for_job(settings, retried["id"])
    finally:
        manager.shutdown()

    assert cancelled["status"] == "cancelled"
    assert retried["id"] != created["id"]
    assert retried_terminal["status"] == "cancelled"
    with connect(settings.database_path) as connection:
        artifact_count = connection.execute(
            """
            SELECT COUNT(*) FROM analysis_artifacts
            WHERE job_id IN (?, ?)
            """,
            (created["id"], retried["id"]),
        ).fetchone()[0]
    assert artifact_count >= 1


def test_malformed_manifest_fails_without_losing_worker_log(
    tmp_path: Path,
) -> None:
    malformed = tmp_path / "malformed.apk"
    with ZipFile(malformed, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"not binary Android XML")
        archive.writestr("classes.dex", b"dex\n035\x00")
    settings = _settings(tmp_path)
    sample_id, _ = _insert_sample(settings, malformed)
    manager = StaticAnalysisManager(settings)
    try:
        created = manager.create(sample_id)
        job = _wait_for_job(settings, created["id"])
    finally:
        manager.shutdown()

    assert job["status"] == "failed"
    assert job["error_code"] == "worker_failed"
    with connect(settings.database_path) as connection:
        artifacts = connection.execute(
            "SELECT artifact_type FROM analysis_artifacts WHERE job_id = ?",
            (job["id"],),
        ).fetchall()
    assert "worker_log" in {row["artifact_type"] for row in artifacts}


def test_static_analysis_api_lists_samples_and_completes_job(
    tmp_path: Path,
) -> None:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "api.sqlite3",
        evidence_directory=tmp_path / "evidence",
        static_analysis_timeout_seconds=30,
    )
    with TestClient(create_app(settings)) as client:
        sample_id, _ = _insert_sample(settings)
        listed = client.get("/api/v1/static-analysis/samples")
        created = client.post(
            f"/api/v1/static-analysis/samples/{sample_id}/jobs"
        )
        job = created.json()
        for _ in range(200):
            if job["status"] in {
                "partial",
                "completed",
                "failed",
                "cancelled",
            }:
                break
            time.sleep(0.03)
            job = client.get(
                f"/api/v1/static-analysis/jobs/{job['id']}"
            ).json()

    assert listed.status_code == 200
    assert listed.json()["samples"][0]["sample_id"] == sample_id
    assert created.status_code == 202
    assert job["status"] == "partial"
    assert job["result"]["identity"]["app_name"] == (
        "TestsAndroguardApplication"
    )
