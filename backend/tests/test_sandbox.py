from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.main import create_app
from backend.app.sandbox import (
    FIREWALL_GROUP,
    REQUIRED_PRIVATE_RANGES,
    CommandResult,
    SandboxError,
    SandboxResetCancelled,
    SandboxResetManager,
    ToolPaths,
    sandbox_environment_snapshot,
    sandbox_workspace,
    scan_sandbox,
    select_profile,
    verify_clean_reset,
)


def settings_for(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "sandbox.sqlite3",
        evidence_directory=tmp_path / "evidence",
        sandbox_directory=tmp_path / "sandbox",
        sandbox_command_timeout_seconds=1,
        sandbox_boot_timeout_seconds=1,
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def no_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "backend.app.sandbox.discover_tools",
        lambda: ToolPaths(None, None, None, None),
    )


def test_missing_android_toolchain_is_persisted_as_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = settings_for(tmp_path)
    no_tools(monkeypatch)

    workspace = scan_sandbox(
        settings,
        memory_bytes=16 * 1024**3,
        disk_bytes=40 * 1024**3,
    )

    checks = {item["key"]: item for item in workspace["checks"]}
    assert workspace["state"] == "blocked"
    assert workspace["installation_enabled"] is False
    assert checks["android-sdk"]["status"] == "blocked"
    assert checks["virtualization"]["status"] == "not_checked"
    assert "Install Android Studio" in checks["android-sdk"]["repair_guidance"]
    assert sandbox_workspace(settings.database_path)["state"] == "blocked"
    assert sandbox_environment_snapshot(settings.database_path) is not None


def _ready_toolchain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    play_store: bool = False,
) -> tuple[ToolPaths, Callable[[list[str], int, str | None], CommandResult]]:
    sdk = tmp_path / "sdk"
    adb = sdk / "platform-tools" / "adb.exe"
    emulator = sdk / "emulator" / "emulator.exe"
    avdmanager = sdk / "cmdline-tools" / "latest" / "bin" / "avdmanager.bat"
    for path in (adb, emulator, avdmanager):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    tools = ToolPaths(sdk, adb, emulator, avdmanager)
    config_path = tmp_path / "avd" / "OfficerSandbox.avd" / "config.ini"
    config_path.parent.mkdir(parents=True)
    config_path.write_text("PlayStore.enabled=false\n", encoding="utf-8")
    monkeypatch.setattr("backend.app.sandbox.discover_tools", lambda: tools)
    monkeypatch.setattr(
        "backend.app.sandbox._profile_details",
        lambda name: {
            "avd_name": name,
            "config_path": str(config_path),
            "system_image": "system-images/android-35/google_apis/x86_64/",
            "android_api": "35",
            "android_version": "35",
            "architecture": "x86_64",
            "play_store_enabled": play_store,
        },
    )

    def runner(
        arguments: list[str],
        _timeout: int,
        _input: str | None,
    ) -> CommandResult:
        joined = " ".join(arguments)
        if "-list-avds" in arguments:
            return CommandResult(0, "OfficerSandbox")
        if "-accel-check" in arguments:
            return CommandResult(0, "WHPX is installed and usable.")
        if "powershell.exe" in arguments[0]:
            return CommandResult(
                0,
                json.dumps(
                    {
                        "Program": str(emulator),
                        "RemoteAddress": sorted(REQUIRED_PRIVATE_RANGES),
                        "Group": FIREWALL_GROUP,
                    }
                ),
            )
        if "version" in joined.casefold():
            return CommandResult(0, "Android tool 1.0")
        return CommandResult(0, "")

    return tools, runner


def test_approved_clean_profile_unlocks_installation_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = settings_for(tmp_path)
    _, runner = _ready_toolchain(tmp_path, monkeypatch)

    selected = select_profile(settings, "OfficerSandbox", runner)
    assert selected["avd_name"] == "OfficerSandbox"
    assert selected["play_store_enabled"] == 0

    with connect(settings.database_path) as connection:
        connection.execute(
            """
            UPDATE sandbox_profiles
            SET clean_snapshot_name = 'apk-evidence-clean',
                clean_snapshot_verified_at = '2026-01-01T00:00:00+00:00',
                baseline_package_fingerprint = ?
            WHERE avd_name = 'OfficerSandbox'
            """,
            ("e3b0c44298fc1c149afbf4c8996fb924" * 2,),
        )

    workspace = scan_sandbox(
        settings,
        runner,
        memory_bytes=16 * 1024**3,
        disk_bytes=40 * 1024**3,
    )
    checks = {item["key"]: item["status"] for item in workspace["checks"]}
    assert workspace["state"] == "ready"
    assert workspace["installation_enabled"] is True
    assert checks["network-isolation"] == "passed"
    assert checks["account-hygiene"] == "passed"
    assert workspace["selected_profile"]["android_api"] == "35"


def test_play_store_image_remains_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = settings_for(tmp_path)
    _, runner = _ready_toolchain(tmp_path, monkeypatch, play_store=True)
    select_profile(settings, "OfficerSandbox", runner)

    workspace = scan_sandbox(
        settings,
        runner,
        memory_bytes=16 * 1024**3,
        disk_bytes=40 * 1024**3,
    )
    check = next(
        item for item in workspace["checks"] if item["key"] == "disposable-image"
    )
    assert check["status"] == "blocked"
    assert "Google Play" in check["detail"]
    assert workspace["installation_enabled"] is False


def test_clean_reset_refuses_to_launch_before_preflight_passes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = settings_for(tmp_path)
    no_tools(monkeypatch)

    with pytest.raises(SandboxError, match="Clean reset is blocked"):
        verify_clean_reset(settings)


def test_sandbox_api_exposes_real_initial_and_blocked_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = settings_for(tmp_path)
    no_tools(monkeypatch)

    with TestClient(create_app(settings)) as client:
        initial = client.get("/api/v1/sandbox")
        checked = client.post("/api/v1/sandbox/checks")

    assert initial.status_code == 200
    assert initial.json()["state"] == "not_checked"
    assert checked.status_code == 200
    assert checked.json()["state"] == "blocked"
    assert checked.json()["installation_enabled"] is False


def test_reset_manager_reports_progress_and_completion(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)

    def verifier(
        _settings: Settings,
        *,
        cancelled,
        progress,
    ) -> dict:
        assert cancelled() is False
        progress(65, "Saving clean snapshot.")
        return {}

    manager = SandboxResetManager(settings, verifier=verifier)
    try:
        created = manager.create()
        deadline = time.monotonic() + 2
        current = created
        while current["status"] not in {"completed", "failed"}:
            assert time.monotonic() < deadline
            time.sleep(0.01)
            current = manager.get(created["id"])
    finally:
        manager.shutdown()

    assert current["status"] == "completed"
    assert current["progress"] == 100
    assert current["completed_at"] is not None


def test_reset_manager_cancels_active_verification(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)

    def verifier(
        _settings: Settings,
        *,
        cancelled,
        progress,
    ) -> dict:
        progress(25, "Waiting for emulator boot.")
        while not cancelled():
            time.sleep(0.01)
        raise SandboxResetCancelled()

    manager = SandboxResetManager(settings, verifier=verifier)
    try:
        created = manager.create()
        manager.cancel(created["id"])
        deadline = time.monotonic() + 2
        current = manager.get(created["id"])
        while current["status"] != "cancelled":
            assert time.monotonic() < deadline
            time.sleep(0.01)
            current = manager.get(created["id"])
    finally:
        manager.shutdown()

    assert current["status"] == "cancelled"
