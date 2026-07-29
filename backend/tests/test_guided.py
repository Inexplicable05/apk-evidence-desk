from __future__ import annotations

import time
from pathlib import Path

import pytest

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.dynamic import CollectedArtifact
from backend.app.guided import (
    GuidedArtifactIntegrityError,
    GuidedResult,
    GuidedSessionError,
    GuidedSessionManager,
    get_guided_session,
    guided_artifact,
    list_guided_workspace,
)


def settings_for(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "guided.sqlite3",
        evidence_directory=tmp_path / "evidence",
        sandbox_directory=tmp_path / "sandbox",
        guided_session_timeout_seconds=5,
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def seed_sample(settings: Settings) -> str:
    case_directory = settings.evidence_directory / "case-1"
    case_directory.mkdir()
    apk_path = case_directory / "fixture.apk"
    apk_path.write_bytes(b"PK\x03\x04guided")
    timestamp = "2026-07-29T12:00:00+00:00"
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, case_status,
                evidence_path, created_at, updated_at
            )
            VALUES (
                'case-1', 'GUIDED-001', 'Guided fixture', 'Officer Rao',
                'active', ?, ?, ?
            )
            """,
            (str(case_directory), timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, evidence_path,
                file_size, created_at
            )
            VALUES (
                'sample-1', 'case-1', 'fixture.apk', ?, 'completed',
                'not_started', 'available', ?, ?, ?
            )
            """,
            ("a" * 64, str(apk_path), apk_path.stat().st_size, timestamp),
        )
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, tool_name,
                previous_sample_status, result_json, created_at, completed_at
            )
            VALUES (
                'static-1', 'sample-1', 'completed', 100, 'Complete',
                'Androguard', 'not_started', ?, ?, ?
            )
            """,
            (
                (
                    '{"identity":{"package_name":"org.example.fixture",'
                    '"main_activity":"org.example.fixture.MainActivity"}}'
                ),
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO sandbox_profiles (
                id, avd_name, config_path, system_image, android_api,
                architecture, is_selected, approved_at,
                clean_snapshot_name, clean_snapshot_verified_at,
                baseline_package_fingerprint, created_at, updated_at
            )
            VALUES (
                'profile-1', 'OfficerSandbox', 'config.ini',
                'system-images/android-35/google_apis/x86_64/', '35',
                'x86_64', 1, ?, 'apk-evidence-clean', ?, ?, ?, ?
            )
            """,
            (timestamp, timestamp, "b" * 64, timestamp, timestamp),
        )
    return "sample-1"


def ready(_settings: Settings) -> dict:
    return {
        "installation_enabled": True,
        "last_checked_at": "2026-07-29T12:00:00+00:00",
    }


def wait_for(
    settings: Settings,
    session_id: str,
    statuses: set[str],
) -> dict:
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        session = get_guided_session(settings.database_path, session_id)
        if session["status"] in statuses:
            return session
        time.sleep(0.01)
    raise AssertionError(
        f"Guided session did not reach {statuses}: "
        f"status={session['status']}; error={session['error_code']}; "
        f"message={session['message']}"
    )


def fake_executor(context, control, progress, action_result) -> GuidedResult:
    action_result(
        type(
            "Provision",
            (),
            {
                "id": context.provision_action_id,
                "action_type": "synthetic_provision",
                "detail": {"profile_label": "Synthetic test data only"},
                "synthetic_value_key": None,
            },
        )(),
        "completed",
        "Synthetic data provisioned.",
        None,
    )
    progress(45, "active", "Guided interaction is active.")
    while (
        not control.stop_event.is_set()
        or (
            not control.emergency_event.is_set()
            and not control.actions.empty()
        )
    ):
        try:
            action = control.actions.get(timeout=0.02)
        except Exception:
            continue
        bookmark = None
        if action.action_type == "bookmark":
            bookmark = context.output_directory / f"bookmark-{action.id}.png"
            bookmark.write_bytes(b"\x89PNG\r\n\x1a\nbookmark")
        action_result(
            action,
            "completed",
            "Synthetic guided action completed.",
            bookmark,
        )
    artifact = context.output_directory / "guided-log.txt"
    artifact.write_text("guided evidence", encoding="utf-8")
    return GuidedResult(
        status=(
            "emergency_stopped"
            if control.emergency_event.is_set()
            else "stopped"
        ),
        cleanup_status="restored",
        summary={
            "host_clipboard_enabled": False,
            "arbitrary_file_transfer_enabled": False,
        },
        events=[
            {
                "event_type": "synthetic_input_observed",
                "category": "interaction",
                "source": "guided_test",
                "confidence": "high",
                "detail": {"synthetic_only": True},
            }
        ],
        artifacts=[CollectedArtifact("guided_log", artifact, "text/plain")],
    )


def failed_cleanup_executor(
    context,
    control,
    progress,
    action_result,
) -> GuidedResult:
    progress(45, "active", "Guided interaction is active.")
    while not control.stop_event.wait(0.02):
        pass
    artifact = context.output_directory / "partial-guided-log.txt"
    artifact.write_text("evidence before cleanup failure", encoding="utf-8")
    return GuidedResult(
        status="stopped",
        cleanup_status="failed",
        summary={"partial_reasons": ["Clean snapshot restore failed."]},
        events=[],
        artifacts=[CollectedArtifact("guided_log", artifact, "text/plain")],
    )


def test_consent_and_readiness_are_mandatory(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=ready,
    )
    try:
        with pytest.raises(GuidedSessionError, match="synthetic"):
            manager.create(sample_id, False)
    finally:
        manager.shutdown()

    blocked = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=lambda _: {"installation_enabled": False},
    )
    try:
        with pytest.raises(GuidedSessionError, match="safety check"):
            blocked.create(sample_id, True)
    finally:
        blocked.shutdown()


def test_guided_actions_use_synthetic_values_and_preserve_bookmarks(
    tmp_path: Path,
) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id, True)
        session = wait_for(settings, created["id"], {"active"})
        assert session["synthetic_profile"]["label"] == "Synthetic test data only"
        assert session["synthetic_profile"]["values"]["test_email"].endswith(
            "@example.invalid"
        )
        with pytest.raises(GuidedSessionError, match="arbitrary text"):
            manager.action(session["id"], "synthetic_text", {})
        manager.action(
            session["id"],
            "synthetic_text",
            {},
            "test_email",
        )
        manager.action(
            session["id"],
            "bookmark",
            {"title": "Permission prompt", "note": "Synthetic flow."},
        )
        manager.action(
            session["id"],
            "note",
            {"title": "", "note": "Officer observation only."},
        )
        manager.action(session["id"], "pause", {})
        paused = get_guided_session(settings.database_path, session["id"])
        assert paused["status"] == "paused"
        with pytest.raises(GuidedSessionError, match="current session state"):
            manager.action(session["id"], "tap", {"x": 0.5, "y": 0.5})
        manager.action(session["id"], "resume", {})
        manager.action(session["id"], "stop", {})
        completed = wait_for(
            settings,
            session["id"],
            {"stopped", "partial", "failed"},
        )
    finally:
        manager.shutdown()

    assert completed["status"] == "stopped"
    assert completed["cleanup_status"] == "restored"
    assert completed["bookmarks"][0]["title"] == "Permission prompt"
    assert completed["events"][0]["claim_label"] == "Observed in guided sandbox"
    assert any(item["filename"] == "guided-log.txt" for item in completed["artifacts"])
    assert completed["summary"]["host_clipboard_enabled"] is False
    with connect(settings.database_path) as connection:
        sample = connection.execute(
            "SELECT dynamic_status, report_status FROM samples WHERE id = ?",
            (sample_id,),
        ).fetchone()
    assert sample["dynamic_status"] == "completed"
    assert sample["report_status"] == "outdated"


def test_emergency_stop_preserves_evidence_and_restores(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id, True)
        wait_for(settings, created["id"], {"active"})
        manager.action(created["id"], "emergency_stop", {})
        result = wait_for(
            settings,
            created["id"],
            {"emergency_stopped", "failed"},
        )
    finally:
        manager.shutdown()

    assert result["status"] == "emergency_stopped"
    assert result["cleanup_status"] == "restored"
    assert result["artifacts"]


def test_cleanup_failure_overrides_a_successful_stop(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=failed_cleanup_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id, True)
        wait_for(settings, created["id"], {"active"})
        manager.action(created["id"], "stop", {})
        result = wait_for(settings, created["id"], {"failed"})
    finally:
        manager.shutdown()

    assert result["cleanup_status"] == "failed"
    assert result["error_code"] == "sandbox_restore_failed"
    assert result["artifacts"][0]["filename"] == "partial-guided-log.txt"
    with connect(settings.database_path) as connection:
        sample = connection.execute(
            "SELECT dynamic_status FROM samples WHERE id = ?",
            (sample_id,),
        ).fetchone()
    assert sample["dynamic_status"] == "failed"


def test_guided_artifact_integrity_is_checked(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id, True)
        wait_for(settings, created["id"], {"active"})
        manager.action(created["id"], "stop", {})
        result = wait_for(settings, created["id"], {"stopped"})
    finally:
        manager.shutdown()

    artifact = result["artifacts"][0]
    path, _, _ = guided_artifact(settings.database_path, artifact["id"])
    path.write_text("tampered", encoding="utf-8")
    with pytest.raises(GuidedArtifactIntegrityError):
        guided_artifact(settings.database_path, artifact["id"])


def test_guided_workspace_uses_persisted_sessions(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = GuidedSessionManager(
        settings,
        executor=fake_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id, True)
        wait_for(settings, created["id"], {"active"})
        manager.action(created["id"], "stop", {})
        wait_for(settings, created["id"], {"stopped"})
    finally:
        manager.shutdown()

    workspace = list_guided_workspace(settings)
    assert workspace["summary"]["sample_count"] == 1
    assert workspace["summary"]["session_count"] == 1
    assert workspace["summary"]["action_count"] >= 2
