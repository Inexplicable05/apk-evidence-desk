from __future__ import annotations

import csv
import hashlib
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.main import create_app
from backend.app.reports import (
    ReportGenerationError,
    ReportIntegrityError,
    generate_report,
    list_report_cases,
    report_file,
)


def _settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "reports.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _seed_report_case(settings: Settings) -> tuple[str, str]:
    case_id = "case-report"
    sample_id = "sample-report"
    case_directory = settings.evidence_directory / case_id
    original_directory = case_directory / "original"
    supporting_directory = case_directory / "supporting"
    original_directory.mkdir(parents=True)
    supporting_directory.mkdir()
    apk_path = original_directory / "evidence.apk"
    apk_path.write_bytes(b"PK\x03\x04report-fixture")
    note_path = supporting_directory / "complaint.txt"
    note_path.write_text("Unicode evidence: नमस्ते", encoding="utf-8")
    timestamp = datetime.now(UTC).isoformat()
    result = {
        "tool": {"name": "Androguard", "version": "4.1.4"},
        "identity": {
            "app_name": "Evidence App",
            "package_name": "org.example.evidence",
            "version_name": "1.0",
            "version_code": "1",
            "minimum_sdk": "23",
            "target_sdk": "35",
            "main_activity": "org.example.MainActivity",
            "architectures": [],
            "dex_files": ["classes.dex"],
            "native_libraries": [],
        },
        "configuration": {"debuggable": False},
        "signature": {"signed": True, "certificates": []},
    }
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, agency_unit,
                case_status, evidence_path, created_at, updated_at,
                source_description, case_notes, legal_authorization,
                collection_timezone
            )
            VALUES (
                ?, 'CYBER-RPT-001', ?, 'Officer Rao', 'Cyber Unit',
                'active', ?, ?, ?, ?, ?, ?, 'Asia/Kolkata'
            )
            """,
            (
                case_id,
                "Unicode केस <script>alert(1)</script>",
                str(case_directory),
                timestamp,
                timestamp,
                "APK received from complainant.",
                "Do not render <img src=x onerror=alert(1)>.",
                "Written authorization reference 42.",
            ),
        )
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, created_at, md5, sha1,
                file_size, evidence_path, original_source_path,
                collected_at, source_modified_at
            )
            VALUES (
                ?, ?, 'evidence.apk', ?, 'partial', 'not_started',
                'not_available', ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                sample_id,
                case_id,
                "a" * 64,
                timestamp,
                "b" * 32,
                "c" * 40,
                apk_path.stat().st_size,
                str(apk_path),
                "D:/intake/evidence.apk",
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, partial_reason,
                tool_name, tool_version, previous_sample_status, result_json,
                created_at, started_at, completed_at
            )
            VALUES (
                'job-report', ?, 'partial', 100, 'Complete with limits',
                'apksigner is unavailable.', 'Androguard', '4.1.4',
                'not_started', ?, ?, ?, ?
            )
            """,
            (
                sample_id,
                json.dumps(result),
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
            VALUES (
                'artifact-report', 'job-report', ?,
                'advanced_source_index', 'Androguard', '4.1.4',
                ?, ?, 100, ?
            )
            """,
            (
                sample_id,
                str(case_directory / "analysis.json"),
                "d" * 64,
                timestamp,
            ),
        )
        evidence = [
            (
                "evidence-sms",
                "permission",
                "requested_permission",
                "Read SMS",
                {
                    "name": "android.permission.READ_SMS",
                    "short_name": "READ SMS",
                    "group": "Messages",
                    "risk": "high",
                },
                "Requested by APK",
            ),
            (
                "evidence-domain",
                "indicator",
                "domain",
                "Domain",
                {
                    "type": "Domain",
                    "value": "command.example.org",
                    "sources": ["classes.dex"],
                    "occurrences": 1,
                },
                "Found in APK",
            ),
            (
                "evidence-payment",
                "indicator",
                "payment_id",
                "Payment ID",
                {
                    "type": "Payment ID",
                    "value": "=formula@upi",
                    "sources": ["assets/config.txt"],
                    "occurrences": 1,
                },
                "Found in APK",
            ),
            (
                "evidence-secret",
                "indicator",
                "secret",
                "Secret",
                {
                    "type": "Secret",
                    "value": "sk-****7890",
                    "sensitive": True,
                    "fingerprint": "e" * 64,
                    "sources": ["assets/config.txt"],
                    "occurrences": 1,
                },
                "Found in APK",
            ),
        ]
        connection.executemany(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label, source_artifact_id,
                tool_name, tool_version, created_at
            )
            VALUES (
                ?, 'job-report', ?, ?, ?, ?, ?, ?,
                'artifact-report', 'Androguard', '4.1.4', ?
            )
            """,
            [
                (
                    evidence_id,
                    sample_id,
                    category,
                    evidence_type,
                    display_name,
                    json.dumps(value),
                    claim_label,
                    timestamp,
                )
                for (
                    evidence_id,
                    category,
                    evidence_type,
                    display_name,
                    value,
                    claim_label,
                ) in evidence
            ],
        )
        connection.execute(
            """
            INSERT INTO supporting_evidence (
                id, case_id, original_filename, original_source_path,
                evidence_path, sha256, file_size, collected_at,
                source_description
            )
            VALUES (
                'support-1', ?, 'complaint.txt', 'D:/intake/complaint.txt',
                ?, ?, ?, ?, 'Complainant statement'
            )
            """,
            (
                case_id,
                str(note_path),
                hashlib.sha256(note_path.read_bytes()).hexdigest(),
                note_path.stat().st_size,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO chain_of_custody (
                case_id, sample_id, occurred_at, actor, action, detail
            )
            VALUES (
                ?, ?, ?, 'Officer Rao', 'apk_preserved', ?
            )
            """,
            (case_id, sample_id, timestamp, f"sha256={'a' * 64}"),
        )
    return case_id, sample_id


def test_report_generation_creates_hashed_immutable_exports(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)

    report = generate_report(settings, case_id, [sample_id])

    assert report["version"] == 1
    assert report["availability"] == "available"
    assert len(report["files"]) == 7
    files = {item["file_type"]: Path(item["local_path"]) for item in report["files"]}
    assert files["officer_pdf"].read_bytes().startswith(b"%PDF")
    pdf_reader = PdfReader(files["officer_pdf"])
    assert len(pdf_reader.pages) == 2
    assert all(
        len(page.extract_text() or "") > 100 for page in pdf_reader.pages
    )
    assert files["technical_html"].is_file()
    assert files["evidence_package_zip"].is_file()
    for item in report["files"]:
        path = Path(item["local_path"])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]

    html_text = files["technical_html"].read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "<a " not in html_text
    assert "command.example.org" in html_text
    snapshot = json.loads(files["snapshot_json"].read_text(encoding="utf-8"))
    assert snapshot["scope"]["dynamic_evidence_available"] is False
    assert "dynamic_screenshots" not in snapshot
    assert snapshot["findings"][0]["analysis_type"] == "static"
    assert any(
        item["display_value"] == "[redacted]"
        for item in snapshot["indicators"]
    )

    with files["indicators_csv"].open(encoding="utf-8", newline="") as source:
        csv_rows = list(csv.DictReader(source))
    payment = next(row for row in csv_rows if row["type"] == "payment_id")
    assert payment["display_value"].startswith("'=")
    with zipfile.ZipFile(files["evidence_package_zip"]) as archive:
        assert set(archive.namelist()) == {
            "officer_report.pdf",
            "technical_report.html",
            "indicators.json",
            "indicators.csv",
            "report_snapshot.json",
            "manifest.json",
        }
        manifest = json.loads(archive.read("manifest.json"))
    assert manifest["snapshot_sha256"] == report["snapshot_sha256"]
    assert len(manifest["files"]) == 5

    first_hashes = {
        item["filename"]: item["sha256"] for item in report["files"]
    }
    second = generate_report(settings, case_id, [sample_id])
    assert second["version"] == 2
    assert second["id"] != report["id"]
    assert all(Path(item["local_path"]).is_file() for item in report["files"])
    assert first_hashes == {
        item["filename"]: item["sha256"] for item in report["files"]
    }
    workspace = list_report_cases(settings)
    versions = workspace["cases"][0]["reports"]
    assert versions[0]["availability"] == "available"
    assert versions[1]["availability"] == "superseded"


def test_report_includes_only_preserved_dynamic_observations(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)
    timestamp = datetime.now(UTC).isoformat()
    screenshot = settings.evidence_directory / case_id / "dynamic-startup.png"
    screenshot.write_bytes(b"\x89PNG\r\n\x1a\npreserved")
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO sandbox_profiles (
                id, avd_name, config_path, system_image, android_api,
                architecture, is_selected, approved_at,
                clean_snapshot_name, clean_snapshot_verified_at,
                baseline_package_fingerprint, created_at, updated_at
            )
            VALUES (
                'profile-report', 'OfficerSandbox', 'config.ini',
                'system-images/android-35/google_apis/x86_64/', '35',
                'x86_64', 1, ?, 'apk-evidence-clean', ?, ?, ?, ?
            )
            """,
            (timestamp, timestamp, "f" * 64, timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO dynamic_runs (
                id, sample_id, sandbox_profile_id, status, progress,
                message, package_name, launcher_activity,
                run_timeout_seconds, artifact_limit_bytes, cleanup_status,
                environment_json, summary_json, created_at, started_at,
                completed_at
            )
            VALUES (
                'run-report', ?, 'profile-report', 'partial', 100,
                'Preserved partial observations.', 'org.example.evidence',
                'org.example.MainActivity', 90, 536870912, 'restored',
                ?, ?, ?, ?, ?
            )
            """,
            (
                sample_id,
                json.dumps({"sandbox_profile": "OfficerSandbox"}),
                json.dumps({"partial_reasons": ["Bounded observation ended."]}),
                timestamp,
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO dynamic_events (
                id, run_id, event_type, category, source, confidence,
                detail_json, observed_at
            )
            VALUES (
                'event-report', 'run-report', 'dns_query', 'network',
                'network_pcap', 'high', ?, ?
            )
            """,
            (json.dumps({"query": "runtime.example.org"}), timestamp),
        )
        connection.execute(
            """
            INSERT INTO dynamic_artifacts (
                id, run_id, artifact_type, filename, evidence_path,
                mime_type, sha256, file_size, created_at
            )
            VALUES (
                'dynamic-artifact-report', 'run-report', 'screenshot',
                'dynamic-startup.png', ?, 'image/png', ?, ?, ?
            )
            """,
            (
                str(screenshot),
                hashlib.sha256(screenshot.read_bytes()).hexdigest(),
                screenshot.stat().st_size,
                timestamp,
            ),
        )
        connection.execute(
            """
            UPDATE samples
            SET dynamic_status = 'partial'
            WHERE id = ?
            """,
            (sample_id,),
        )

    report = generate_report(settings, case_id, [sample_id])
    files = {item["file_type"]: Path(item["local_path"]) for item in report["files"]}
    snapshot = json.loads(files["snapshot_json"].read_text(encoding="utf-8"))
    dynamic = snapshot["samples"][0]["dynamic_analysis"]

    assert snapshot["scope"]["dynamic_evidence_available"] is True
    assert dynamic["evidence_label"] == "Observed in sandbox"
    assert dynamic["run"]["events"][0]["detail"]["query"] == "runtime.example.org"
    assert dynamic["run"]["cleanup_status"] == "restored"
    assert snapshot["dynamic_screenshots"][0]["sha256"] == hashlib.sha256(
        screenshot.read_bytes()
    ).hexdigest()
    html_text = files["technical_html"].read_text(encoding="utf-8")
    assert "runtime.example.org" in html_text
    assert "Observed in sandbox" in html_text
    assert any("certificate-pinned" in item for item in snapshot["limitations"])


def test_report_preserves_guided_actions_bookmarks_and_input_origin(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)
    timestamp = datetime.now(UTC).isoformat()
    screenshot = settings.evidence_directory / case_id / "guided-bookmark.png"
    screenshot.write_bytes(b"\x89PNG\r\n\x1a\nguided-bookmark")
    synthetic_profile = {
        "label": "Synthetic test data only",
        "values": {"test_email": "officer-test@example.invalid"},
    }
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO sandbox_profiles (
                id, avd_name, config_path, system_image, android_api,
                architecture, is_selected, approved_at,
                clean_snapshot_name, clean_snapshot_verified_at,
                baseline_package_fingerprint, created_at, updated_at
            )
            VALUES (
                'profile-guided-report', 'OfficerSandbox', 'config.ini',
                'system-images/android-35/google_apis/x86_64/', '35',
                'x86_64', 1, ?, 'apk-evidence-clean', ?, ?, ?, ?
            )
            """,
            (timestamp, timestamp, "f" * 64, timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO guided_sessions (
                id, sample_id, sandbox_profile_id, status, progress,
                message, package_name, launcher_activity,
                session_timeout_seconds, synthetic_profile_json,
                consented_at, output_directory, cleanup_status,
                summary_json, created_at, started_at, completed_at
            )
            VALUES (
                'guided-report', ?, 'profile-guided-report', 'stopped', 100,
                'Guided evidence preserved.', 'org.example.evidence',
                'org.example.MainActivity', 300, ?, ?, ?, 'restored',
                ?, ?, ?, ?
            )
            """,
            (
                sample_id,
                json.dumps(synthetic_profile),
                timestamp,
                str(screenshot.parent),
                json.dumps(
                    {
                        "host_clipboard_enabled": False,
                        "arbitrary_file_transfer_enabled": False,
                    }
                ),
                timestamp,
                timestamp,
                timestamp,
            ),
        )
        connection.executemany(
            """
            INSERT INTO guided_actions (
                id, session_id, action_type, detail_json,
                synthetic_value_key, result_status, result_detail,
                occurred_at, completed_at
            )
            VALUES (?, 'guided-report', ?, ?, ?, 'completed', ?, ?, ?)
            """,
            [
                (
                    "guided-text-action",
                    "synthetic_text",
                    json.dumps({"source": "generated_synthetic_profile"}),
                    "test_email",
                    "Synthetic guided action completed.",
                    timestamp,
                    timestamp,
                ),
                (
                    "guided-bookmark-action",
                    "bookmark",
                    json.dumps(
                        {
                            "title": "Permission prompt",
                            "note": "Prompt shown after synthetic input.",
                        }
                    ),
                    None,
                    "Evidence bookmark screenshot captured.",
                    timestamp,
                    timestamp,
                ),
            ],
        )
        connection.execute(
            """
            INSERT INTO guided_events (
                id, session_id, event_type, category, source,
                confidence, detail_json, observed_at
            )
            VALUES (
                'guided-event-report', 'guided-report',
                'observable_api_access', 'contacts', 'appops',
                'medium', ?, ?
            )
            """,
            (json.dumps({"operation": "READ_CONTACTS"}), timestamp),
        )
        connection.execute(
            """
            INSERT INTO guided_artifacts (
                id, session_id, artifact_type, filename, evidence_path,
                mime_type, sha256, file_size, created_at
            )
            VALUES (
                'guided-artifact-report', 'guided-report',
                'bookmark_screenshot', 'guided-bookmark.png', ?,
                'image/png', ?, ?, ?
            )
            """,
            (
                str(screenshot),
                hashlib.sha256(screenshot.read_bytes()).hexdigest(),
                screenshot.stat().st_size,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO guided_bookmarks (
                id, session_id, action_id, artifact_id,
                title, note, created_at
            )
            VALUES (
                'bookmark-report', 'guided-report',
                'guided-bookmark-action', 'guided-artifact-report',
                'Permission prompt',
                'Prompt shown after synthetic input.', ?
            )
            """,
            (timestamp,),
        )
        connection.execute(
            "UPDATE samples SET dynamic_status = 'completed' WHERE id = ?",
            (sample_id,),
        )

    report = generate_report(settings, case_id, [sample_id])
    files = {item["file_type"]: Path(item["local_path"]) for item in report["files"]}
    snapshot = json.loads(files["snapshot_json"].read_text(encoding="utf-8"))
    guided = snapshot["samples"][0]["dynamic_analysis"]["guided_session"]

    assert snapshot["scope"]["dynamic_evidence_available"] is True
    assert guided["cleanup_status"] == "restored"
    synthetic_action = next(
        action
        for action in guided["actions"]
        if action["action_type"] == "synthetic_text"
    )
    assert synthetic_action["input_origin"] == "generated synthetic profile"
    assert guided["bookmarks"][0]["title"] == "Permission prompt"
    assert guided["events"][0]["claim_label"] == "Observed in guided sandbox"
    assert snapshot["dynamic_screenshots"][0]["sha256"] == hashlib.sha256(
        screenshot.read_bytes()
    ).hexdigest()
    html_text = files["technical_html"].read_text(encoding="utf-8")
    assert "Guided session action history" in html_text
    assert "generated synthetic profile" in html_text
    assert "Prompt shown after synthetic input." in html_text


def test_report_review_changes_mark_latest_version_outdated(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)
    report = generate_report(settings, case_id, [sample_id])
    with connect(settings.database_path) as connection:
        finding_id = connection.execute(
            """
            SELECT f.id
            FROM findings f
            JOIN risk_snapshots r ON r.id = f.snapshot_id
            WHERE r.is_current = 1
            LIMIT 1
            """
        ).fetchone()["id"]

    with TestClient(create_app(settings)) as client:
        reviewed = client.post(
            f"/api/v1/findings/{finding_id}/review",
            json={"disposition": "relevant", "note": "Relevant to report."},
        )
        workspace = client.get("/api/v1/reports/cases")

    assert reviewed.status_code == 200
    latest = workspace.json()["cases"][0]["reports"][0]
    assert latest["id"] == report["id"]
    assert latest["availability"] == "outdated"


def test_report_file_download_verifies_integrity(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)
    report = generate_report(settings, case_id, [sample_id])
    html_file = next(
        item for item in report["files"] if item["file_type"] == "technical_html"
    )

    path, mime_type, filename = report_file(settings, html_file["id"])
    assert path.name == filename == "technical_report.html"
    assert mime_type.startswith("text/html")
    path.write_text("tampered", encoding="utf-8")
    with pytest.raises(ReportIntegrityError, match="SHA-256"):
        report_file(settings, html_file["id"])


def test_generation_failure_is_preserved_as_a_version(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)
    case_directory = settings.evidence_directory / case_id
    case_directory.rename(settings.evidence_directory / "missing-case")

    with pytest.raises(ReportGenerationError, match="unavailable"):
        generate_report(settings, case_id, [sample_id])

    workspace = list_report_cases(settings)
    failed = workspace["cases"][0]["reports"][0]
    assert failed["status"] == "failed"
    assert failed["availability"] == "failed"
    assert failed["files"] == []


def test_reports_api_generates_and_downloads_package(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    case_id, sample_id = _seed_report_case(settings)

    with TestClient(create_app(settings)) as client:
        created = client.post(
            f"/api/v1/reports/cases/{case_id}",
            json={"sample_ids": [sample_id]},
        )
        package = next(
            item
            for item in created.json()["files"]
            if item["file_type"] == "evidence_package_zip"
        )
        downloaded = client.get(f"/api/v1/reports/files/{package['id']}")

    assert created.status_code == 200
    assert downloaded.status_code == 200
    assert downloaded.content.startswith(b"PK")
    assert "attachment" in downloaded.headers["content-disposition"]
