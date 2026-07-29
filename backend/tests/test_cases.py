from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect
from backend.app.main import create_app


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "cases.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )


def _insert_case(
    settings: Settings,
    *,
    case_id: str = "case-1",
    case_number: str = "CYBER-2026-001",
    title: str = "Messaging fraud inquiry",
    officer_name: str = "Officer Rao",
    case_status: str = "active",
    evidence_path: str | None = None,
) -> None:
    timestamp = datetime.now(UTC).isoformat()
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, agency_unit,
                case_status, evidence_path, created_at, updated_at, archived_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                case_number,
                title,
                officer_name,
                "Cyber Crime Unit",
                case_status,
                evidence_path,
                timestamp,
                timestamp,
                timestamp if case_status == "archived" else None,
            ),
        )


def _insert_sample(
    settings: Settings,
    *,
    sample_id: str = "sample-1",
    case_id: str = "case-1",
    apk_filename: str = "courier-update.apk",
    sha256: str = "a" * 64,
    static_status: str = "completed",
    dynamic_status: str = "not_started",
    report_status: str = "available",
) -> None:
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample_id,
                case_id,
                apk_filename,
                sha256,
                static_status,
                dynamic_status,
                report_status,
                datetime.now(UTC).isoformat(),
            ),
        )


def test_case_list_has_real_empty_state(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/v1/cases")

    assert response.status_code == 200
    assert response.json() == {
        "items": [],
        "total": 0,
        "page": 1,
        "page_size": 50,
        "counts": {
            "active": 0,
            "in_progress": 0,
            "needs_review": 0,
            "archived": 0,
        },
        "sandbox_state": "not_checked",
        "sandbox_installation_enabled": False,
    }


def test_case_search_filters_and_status_derivation(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        _insert_case(settings)
        _insert_sample(settings)
        _insert_case(
            settings,
            case_id="case-2",
            case_number="CYBER-2026-002",
            title="Archived inquiry",
            officer_name="Officer Sen",
            case_status="archived",
        )
        _insert_case(
            settings,
            case_id="case-3",
            case_number="CYBER-2026-003",
            title="Failed analysis inquiry",
            officer_name="Officer Das",
        )
        _insert_sample(
            settings,
            sample_id="sample-3",
            case_id="case-3",
            apk_filename="failed-analysis.apk",
            sha256="b" * 64,
            static_status="failed",
            dynamic_status="not_started",
            report_status="failed",
        )

        for query in [
            "CYBER-2026-001",
            "Messaging fraud",
            "Officer Rao",
            "courier-update.apk",
            "a" * 64,
        ]:
            response = client.get("/api/v1/cases", params={"query": query})
            assert response.status_code == 200
            assert [item["id"] for item in response.json()["items"]] == [
                "case-1"
            ]

        active = client.get(
            "/api/v1/cases", params={"case_status": "active"}
        ).json()
        completed = client.get(
            "/api/v1/cases", params={"analysis_status": "completed"}
        ).json()
        archived = client.get(
            "/api/v1/cases", params={"case_status": "archived"}
        ).json()
        needs_review = client.get(
            "/api/v1/cases", params={"analysis_status": "needs_review"}
        ).json()

    assert active["total"] == 2
    assert completed["items"][0]["overall_analysis_status"] == "completed"
    assert completed["items"][0]["report_status"] == "available"
    assert archived["items"][0]["id"] == "case-2"
    assert archived["items"][0]["overall_analysis_status"] == "not_started"
    assert needs_review["items"][0]["id"] == "case-3"


def test_case_list_is_paginated(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        for index in range(120):
            _insert_case(
                settings,
                case_id=f"case-{index}",
                case_number=f"CYBER-2026-{index:03d}",
                title=f"Case {index}",
                officer_name="Officer Rao",
            )

        second_page = client.get(
            "/api/v1/cases",
            params={"page": 2, "page_size": 50},
        ).json()
        third_page = client.get(
            "/api/v1/cases",
            params={"page": 3, "page_size": 50},
        ).json()

    assert second_page["total"] == 120
    assert len(second_page["items"]) == 50
    assert len(third_page["items"]) == 20


def test_archive_restore_open_and_missing_evidence(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    evidence_path = tmp_path / "case-evidence"
    evidence_path.mkdir()
    evidence_file = evidence_path / "preserved.txt"
    evidence_file.write_text("preserved", encoding="utf-8")

    with TestClient(create_app(settings)) as client:
        _insert_case(settings, evidence_path=str(evidence_path))

        detail = client.get("/api/v1/cases/case-1")
        opened = client.post("/api/v1/cases/case-1/opened")
        archived = client.post("/api/v1/cases/case-1/archive")
        restored = client.post("/api/v1/cases/case-1/restore")

    assert detail.json()["evidence_status"] == "available"
    assert opened.status_code == 201
    assert archived.json()["case_status"] == "archived"
    assert restored.json()["case_status"] == "active"
    assert evidence_file.read_text(encoding="utf-8") == "preserved"

    evidence_file.unlink()
    evidence_path.rmdir()
    with TestClient(create_app(settings)) as client:
        missing = client.get("/api/v1/cases/case-1")
    assert missing.json()["evidence_status"] == "missing"

    with connect(settings.database_path) as connection:
        actions = {
            row["action"]
            for row in connection.execute(
                """
                SELECT action FROM audit_log
                WHERE action IN ('case_opened', 'case_archived', 'case_restored')
                """
            ).fetchall()
        }
    assert actions == {"case_opened", "case_archived", "case_restored"}


def test_unknown_case_uses_shared_not_found_shape(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/v1/cases/unknown")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
