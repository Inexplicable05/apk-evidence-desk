from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect
from backend.app.main import create_app


def test_health_readiness_and_audit(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "service.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )

    with TestClient(create_app(settings)) as client:
        health = client.get("/api/v1/health")
        readiness = client.get("/api/v1/readiness")
        audit = client.post(
            "/api/v1/audit/events",
            json={"action": "test_event", "detail": "real test event"},
        )

    assert health.status_code == 200
    assert health.json()["database"] == "ready"
    assert readiness.status_code == 200
    assert readiness.json()["overall"] == "ready"
    assert audit.status_code == 201

    with connect(settings.database_path) as connection:
        actions = {
            row["action"]
            for row in connection.execute("SELECT action FROM audit_log").fetchall()
        }

    assert {"service_started", "service_stopped", "test_event"} <= actions


def test_invalid_audit_event_uses_shared_error_shape(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "validation.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )

    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/api/v1/audit/events",
            json={"action": "Not Allowed", "detail": ""},
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert response.json()["error"]["request_id"]
    assert response.headers["X-Request-ID"]


def test_intake_rejects_blank_required_metadata(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "blank.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/api/v1/intakes",
            json={
                "case_number": "   ",
                "title": "Case",
                "officer_name": "Officer",
                "source_description": "Local file",
                "collection_timezone": "UTC",
                "apk_path": "C:\\missing.apk",
            },
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
