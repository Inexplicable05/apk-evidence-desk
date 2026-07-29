from __future__ import annotations

import time
import struct
from pathlib import Path

import pytest

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.dynamic import (
    CollectedArtifact,
    DynamicArtifactIntegrityError,
    DynamicRunError,
    DynamicRunManager,
    ExecutionResult,
    dynamic_artifact,
    get_dynamic_run,
    list_dynamic_workspace,
    _pcap_network_events,
)


def settings_for(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "dynamic.sqlite3",
        evidence_directory=tmp_path / "evidence",
        sandbox_directory=tmp_path / "sandbox",
        dynamic_run_timeout_seconds=5,
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def seed_sample(settings: Settings) -> str:
    case_directory = settings.evidence_directory / "case-1"
    case_directory.mkdir()
    apk_path = case_directory / "fixture.apk"
    apk_path.write_bytes(b"PK\x03\x04fixture")
    timestamp = "2026-07-29T12:00:00+00:00"
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, case_status,
                evidence_path, created_at, updated_at
            )
            VALUES (
                'case-1', 'DYN-001', 'Dynamic fixture', 'Officer Rao',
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


def wait_for_terminal(settings: Settings, run_id: str) -> dict:
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        run = get_dynamic_run(settings.database_path, run_id)
        if run["status"] in {
            "completed",
            "partial",
            "failed",
            "cancelled",
            "timed_out",
        }:
            return run
        time.sleep(0.01)
    raise AssertionError("Dynamic run did not finish.")


def successful_executor(context, cancelled, progress) -> ExecutionResult:
    assert cancelled() is False
    progress(30, "running", "Launching fixture.")
    log_path = context.output_directory / "logcat.txt"
    log_path.write_text("fixture observed\n", encoding="utf-8")
    return ExecutionResult(
        status="completed",
        cleanup_status="restored",
        summary={
            "event_count": 1,
            "artifact_count": 1,
            "partial_reasons": [],
        },
        collectors={
            "logcat": ("completed", "Captured."),
        },
        events=[
            {
                "event_type": "application_launched",
                "category": "lifecycle",
                "source": "adb",
                "confidence": "high",
                "detail": {"package": context.package_name},
            }
        ],
        artifacts=[
            CollectedArtifact("logcat", log_path, "text/plain"),
        ],
    )


def test_pcap_parser_records_dns_and_destination_metadata(tmp_path: Path) -> None:
    query = b"\x07fixture\x07example\x03org\x00"
    dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + query + b"\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 49152, 53, 8 + len(dns), 0) + dns
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        1,
        0,
        64,
        17,
        0,
        b"\x0a\x00\x00\x02",
        b"\x08\x08\x08\x08",
    )
    packet = b"\x00" * 12 + b"\x08\x00" + ip + udp
    pcap = (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1, 0, len(packet), len(packet))
        + packet
    )
    path = tmp_path / "network.pcap"
    path.write_bytes(pcap)

    events = _pcap_network_events(path)

    assert any(
        event["event_type"] == "dns_query"
        and event["detail"]["query"] == "fixture.example.org"
        for event in events
    )
    assert any(
        event["event_type"] == "network_destination"
        and event["detail"]["destination"] == "8.8.8.8"
        and event["detail"]["port"] == 53
        for event in events
    )


def test_dynamic_run_persists_observations_hashes_and_cleanup(
    tmp_path: Path,
) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = DynamicRunManager(
        settings,
        executor=successful_executor,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id)
        run = wait_for_terminal(settings, created["id"])
    finally:
        manager.shutdown()

    assert run["status"] == "completed"
    assert run["cleanup_status"] == "restored"
    assert run["events"][0]["claim_label"] == "Observed in sandbox"
    assert len(run["artifacts"][0]["sha256"]) == 64
    assert run["collectors"][0]["status"] == "completed"
    with connect(settings.database_path) as connection:
        sample = connection.execute(
            "SELECT dynamic_status, report_status FROM samples WHERE id = ?",
            (sample_id,),
        ).fetchone()
    assert sample["dynamic_status"] == "completed"
    assert sample["report_status"] == "outdated"


def test_cleanup_failure_prevents_a_successful_run_status(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)

    def cleanup_failed(context, cancelled, progress) -> ExecutionResult:
        result = successful_executor(context, cancelled, progress)
        return ExecutionResult(
            status=result.status,
            cleanup_status="failed",
            summary=result.summary,
            collectors=result.collectors,
            events=result.events,
            artifacts=result.artifacts,
        )

    manager = DynamicRunManager(
        settings,
        executor=cleanup_failed,
        readiness_checker=ready,
    )
    try:
        run = wait_for_terminal(settings, manager.create(sample_id)["id"])
    finally:
        manager.shutdown()

    assert run["status"] == "failed"
    assert run["error_code"] == "sandbox_restore_failed"
    assert run["cleanup_status"] == "failed"


def test_execution_failure_preserves_artifacts_and_true_cleanup_state(
    tmp_path: Path,
) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)

    def failed_install(context, cancelled, progress) -> ExecutionResult:
        progress(32, "running", "Installing fixture.")
        log_path = context.output_directory / "install-log.txt"
        log_path.write_text("INSTALL_FAILED_INVALID_APK", encoding="utf-8")
        return ExecutionResult(
            status="failed",
            cleanup_status="restored",
            summary={"partial_reasons": ["The APK could not be installed."]},
            collectors={"logcat": ("partial", "Install failure captured.")},
            events=[],
            artifacts=[CollectedArtifact("install_log", log_path, "text/plain")],
            error_code="install_failed",
            error_message="The APK could not be installed in the clean sandbox.",
        )

    manager = DynamicRunManager(
        settings,
        executor=failed_install,
        readiness_checker=ready,
    )
    try:
        run = wait_for_terminal(settings, manager.create(sample_id)["id"])
    finally:
        manager.shutdown()

    assert run["status"] == "failed"
    assert run["cleanup_status"] == "restored"
    assert run["error_code"] == "install_failed"
    assert run["artifacts"][0]["filename"] == "install-log.txt"


def test_cancellation_preserves_partial_artifact_and_restored_state(
    tmp_path: Path,
) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)

    def cancellable(context, cancelled, progress) -> ExecutionResult:
        progress(40, "running", "Observing fixture.")
        while not cancelled():
            time.sleep(0.01)
        artifact = context.output_directory / "partial.txt"
        artifact.write_text("preserved before cancellation", encoding="utf-8")
        return ExecutionResult(
            status="cancelled",
            cleanup_status="restored",
            summary={"partial_reasons": ["Officer cancelled the run."]},
            collectors={"logcat": ("partial", "Stopped on cancellation.")},
            events=[],
            artifacts=[CollectedArtifact("partial_log", artifact, "text/plain")],
        )

    manager = DynamicRunManager(
        settings,
        executor=cancellable,
        readiness_checker=ready,
    )
    try:
        created = manager.create(sample_id)
        manager.cancel(created["id"])
        run = wait_for_terminal(settings, created["id"])
    finally:
        manager.shutdown()

    assert run["status"] == "cancelled"
    assert run["cleanup_status"] == "restored"
    assert run["artifacts"][0]["filename"] == "partial.txt"


def test_readiness_gate_blocks_executor_creation(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = DynamicRunManager(
        settings,
        executor=successful_executor,
        readiness_checker=lambda _settings: {
            "installation_enabled": False,
            "last_checked_at": None,
        },
    )
    try:
        with pytest.raises(DynamicRunError, match="safety check"):
            manager.create(sample_id)
    finally:
        manager.shutdown()

    assert list_dynamic_workspace(settings)["summary"]["run_count"] == 0


def test_artifact_integrity_is_verified_on_access(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    sample_id = seed_sample(settings)
    manager = DynamicRunManager(
        settings,
        executor=successful_executor,
        readiness_checker=ready,
    )
    try:
        run = wait_for_terminal(settings, manager.create(sample_id)["id"])
    finally:
        manager.shutdown()
    artifact = run["artifacts"][0]
    path, mime_type, filename = dynamic_artifact(
        settings.database_path,
        artifact["id"],
    )
    assert path.name == filename == "logcat.txt"
    assert mime_type == "text/plain"

    path.write_text("tampered", encoding="utf-8")
    with pytest.raises(DynamicArtifactIntegrityError):
        dynamic_artifact(settings.database_path, artifact["id"])
