from __future__ import annotations

import hashlib
import time
from dataclasses import replace
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.main import create_app
from backend.app.intake import (
    IntakeAttachment,
    IntakeCancelled,
    IntakeError,
    IntakeRequest,
    perform_intake,
)


def _settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "intake.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _valid_apk(path: Path, payload: bytes = b"dex\n035\x00") -> Path:
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00manifest")
        archive.writestr("classes.dex", payload)
    return path


def _request(apk: Path, case_number: str = "CYBER-2026-001") -> IntakeRequest:
    return IntakeRequest(
        case_number=case_number,
        title="Suspicious messaging application",
        officer_name="Officer Rao",
        agency_unit="Cyber Crime Unit",
        source_description="Received on sealed USB evidence item USB-14.",
        case_notes=None,
        legal_authorization="Warrant 14/2026",
        collection_timezone="Asia/Calcutta",
        apk_path=str(apk),
    )


def _perform(settings: Settings, request: IntakeRequest, job_id: str):
    return perform_intake(
        settings,
        request,
        job_id=job_id,
        progress=lambda _status, _progress: None,
        cancelled=lambda: False,
    )


def test_valid_apk_is_preserved_and_hash_verified(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    source = _valid_apk(tmp_path / "evidence sample.apk")
    attachment = tmp_path / "officer note.txt"
    attachment.write_text("Collected with evidence item.", encoding="utf-8")
    original_bytes = source.read_bytes()
    request = replace(
        _request(source),
        attachments=(
            IntakeAttachment(
                path=str(attachment),
                source_description="Officer collection note.",
            ),
        ),
    )

    result = _perform(settings, request, "valid")

    with connect(settings.database_path) as connection:
        case = connection.execute(
            "SELECT * FROM cases WHERE id = ?", (result.case_id,)
        ).fetchone()
        sample = connection.execute(
            "SELECT * FROM samples WHERE id = ?", (result.sample_id,)
        ).fetchone()
        custody = connection.execute(
            "SELECT * FROM chain_of_custody WHERE sample_id = ?",
            (result.sample_id,),
        ).fetchone()
        supporting = connection.execute(
            "SELECT * FROM supporting_evidence WHERE case_id = ?",
            (result.case_id,),
        ).fetchone()

    preserved = Path(sample["evidence_path"])
    assert source.read_bytes() == original_bytes
    assert preserved.read_bytes() == original_bytes
    assert sample["apk_filename"] == "evidence sample.apk"
    assert sample["md5"] == hashlib.md5(
        original_bytes, usedforsecurity=False
    ).hexdigest()
    assert sample["sha1"] == hashlib.sha1(
        original_bytes, usedforsecurity=False
    ).hexdigest()
    assert sample["sha256"] == hashlib.sha256(original_bytes).hexdigest()
    assert case["source_description"].startswith("Received on sealed USB")
    assert custody["action"] == "apk_preserved"
    assert Path(supporting["evidence_path"]).read_bytes() == attachment.read_bytes()
    assert supporting["sha256"] == hashlib.sha256(
        attachment.read_bytes()
    ).hexdigest()
    assert not list(settings.evidence_directory.glob(".intake-*"))


@pytest.mark.parametrize(
    ("filename", "contents", "error_code"),
    [
        ("renamed.apk", b"not a zip", "invalid_apk"),
        ("wrong.zip", b"not an apk", "invalid_extension"),
    ],
)
def test_invalid_or_renamed_files_are_rejected_and_cleaned(
    tmp_path: Path,
    filename: str,
    contents: bytes,
    error_code: str,
) -> None:
    settings = _settings(tmp_path)
    source = tmp_path / filename
    source.write_bytes(contents)

    with pytest.raises(IntakeError) as captured:
        _perform(settings, _request(source), "invalid")

    assert captured.value.code == error_code
    assert not list(settings.evidence_directory.iterdir())
    with connect(settings.database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0


def test_duplicate_apk_points_to_existing_case(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    source = _valid_apk(tmp_path / "sample.apk")
    first = _perform(settings, _request(source), "first")

    with pytest.raises(IntakeError) as captured:
        _perform(
            settings,
            _request(source, case_number="CYBER-2026-002"),
            "duplicate",
        )

    assert captured.value.code == "duplicate_apk"
    assert captured.value.existing_case_id == first.case_id
    with connect(settings.database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 1
    assert not (settings.evidence_directory / ".intake-duplicate").exists()


def test_cancelled_intake_leaves_no_case_or_staging_directory(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    source = _valid_apk(tmp_path / "cancel.apk")

    with pytest.raises(IntakeCancelled):
        perform_intake(
            settings,
            _request(source),
            job_id="cancelled",
            progress=lambda _status, _progress: None,
            cancelled=lambda: True,
        )

    assert not list(settings.evidence_directory.iterdir())
    with connect(settings.database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0


def test_intake_api_runs_job_to_completion(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "api.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    source = _valid_apk(tmp_path / "api-sample.apk")
    payload = {
        "case_number": "CYBER-2026-API",
        "title": "API intake",
        "officer_name": "Officer Rao",
        "agency_unit": None,
        "source_description": "Local evidence drive.",
        "case_notes": None,
        "legal_authorization": None,
        "collection_timezone": "Asia/Calcutta",
        "apk_path": str(source),
        "attachments": [],
    }

    with TestClient(create_app(settings)) as client:
        created = client.post("/api/v1/intakes", json=payload)
        assert created.status_code == 202
        job = created.json()
        for _ in range(100):
            if job["status"] in {
                "completed",
                "failed",
                "cancelled",
                "duplicate",
            }:
                break
            time.sleep(0.02)
            job = client.get(f"/api/v1/intakes/{job['id']}").json()

    assert job["status"] == "completed"
    assert job["result"]["case_number"] == "CYBER-2026-API"
    assert len(job["result"]["sha256"]) == 64
