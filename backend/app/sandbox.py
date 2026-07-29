from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Literal

from .audit import record_event
from .config import Settings
from .db import connect

CheckStatus = Literal["passed", "warning", "blocked", "not_checked"]
CheckCategory = Literal["host", "tools", "profile", "isolation", "reset"]

APPROVED_PROFILE_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
FIREWALL_GROUP = "APK Evidence Desk Sandbox Isolation"
REQUIRED_PRIVATE_RANGES = {
    "localsubnet",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
}
MANDATORY_CHECKS = {
    "host-os",
    "host-ram",
    "host-disk",
    "android-sdk",
    "adb-tool",
    "emulator-tool",
    "avdmanager-tool",
    "virtualization",
    "approved-profile",
    "disposable-image",
    "stale-locks",
    "network-isolation",
    "account-hygiene",
    "third-party-apps",
    "clean-reset",
}
RESET_PREREQUISITES = MANDATORY_CHECKS - {
    "account-hygiene",
    "third-party-apps",
    "clean-reset",
}


class SandboxError(RuntimeError):
    pass


class SandboxProfileNotFoundError(LookupError):
    pass


class SandboxResetCancelled(RuntimeError):
    pass


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


@dataclass(frozen=True)
class ToolPaths:
    sdk_root: Path | None
    adb: Path | None
    emulator: Path | None
    avdmanager: Path | None


CommandRunner = Callable[[list[str], int, str | None], CommandResult]
ProgressCallback = Callable[[int, str], None]
CancelledCallback = Callable[[], bool]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _run_command(
    arguments: list[str],
    timeout_seconds: int,
    input_text: str | None = None,
) -> CommandResult:
    try:
        completed = subprocess.run(
            arguments,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            ),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return CommandResult(1, str(error))
    output = "\n".join(
        part.strip()
        for part in (completed.stdout, completed.stderr)
        if part and part.strip()
    )
    return CommandResult(completed.returncode, output)


def _candidate_sdk_roots() -> list[Path]:
    candidates = []
    for variable in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if value := os.environ.get(variable):
            candidates.append(Path(value).expanduser())
    home = Path.home()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "Android" / "Sdk")
    candidates.extend(
        [
            home / "AppData" / "Local" / "Android" / "Sdk",
            home / "Library" / "Android" / "sdk",
            home / "Android" / "Sdk",
        ]
    )
    unique: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in unique:
            unique.append(resolved)
    return unique


def _tool_in_sdk(root: Path, relative_paths: list[str]) -> Path | None:
    for relative_path in relative_paths:
        candidate = root / relative_path
        if candidate.is_file():
            return candidate
    return None


def _latest_command_line_tool(root: Path, name: str) -> Path | None:
    command_root = root / "cmdline-tools"
    if not command_root.is_dir():
        return None
    suffix = ".bat" if os.name == "nt" else ""
    candidates = [
        directory / "bin" / f"{name}{suffix}"
        for directory in command_root.iterdir()
        if directory.is_dir()
    ]
    candidates = [candidate for candidate in candidates if candidate.is_file()]
    return sorted(candidates, reverse=True)[0] if candidates else None


def discover_tools() -> ToolPaths:
    sdk_root = next(
        (candidate for candidate in _candidate_sdk_roots() if candidate.is_dir()),
        None,
    )
    executable_suffix = ".exe" if os.name == "nt" else ""
    adb = (
        _tool_in_sdk(
            sdk_root,
            [f"platform-tools/adb{executable_suffix}"],
        )
        if sdk_root
        else None
    )
    emulator = (
        _tool_in_sdk(
            sdk_root,
            [f"emulator/emulator{executable_suffix}"],
        )
        if sdk_root
        else None
    )
    avdmanager = (
        _latest_command_line_tool(sdk_root, "avdmanager")
        if sdk_root
        else None
    )
    return ToolPaths(
        sdk_root=sdk_root,
        adb=adb or _which_path("adb"),
        emulator=emulator or _which_path("emulator"),
        avdmanager=avdmanager or _which_path("avdmanager"),
    )


def _which_path(name: str) -> Path | None:
    value = shutil.which(name)
    return Path(value).resolve() if value else None


def _physical_memory_bytes() -> int | None:
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("length", ctypes.c_ulong),
                ("memory_load", ctypes.c_ulong),
                ("total_physical", ctypes.c_ulonglong),
                ("available_physical", ctypes.c_ulonglong),
                ("total_page_file", ctypes.c_ulonglong),
                ("available_page_file", ctypes.c_ulonglong),
                ("total_virtual", ctypes.c_ulonglong),
                ("available_virtual", ctypes.c_ulonglong),
                ("available_extended_virtual", ctypes.c_ulonglong),
            ]

        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.total_physical)
        return None
    if Path("/proc/meminfo").is_file():
        match = re.search(
            r"^MemTotal:\s+(\d+)\s+kB",
            Path("/proc/meminfo").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
        return int(match.group(1)) * 1024 if match else None
    return None


def _format_bytes(value: int | None) -> str:
    if value is None:
        return "Unknown"
    return f"{value / (1024**3):.1f} GB"


def _check(
    key: str,
    category: CheckCategory,
    label: str,
    status: CheckStatus,
    detail: str,
    repair_guidance: str | None = None,
    detected_value: str | None = None,
) -> dict:
    return {
        "key": key,
        "category": category,
        "label": label,
        "status": status,
        "detail": detail,
        "repair_guidance": repair_guidance,
        "detected_value": detected_value,
    }


def _version(
    executable: Path | None,
    arguments: list[str],
    runner: CommandRunner,
    timeout: int,
) -> str | None:
    if executable is None:
        return None
    result = runner([str(executable), *arguments], timeout, None)
    if not result.output:
        return None
    return result.output.splitlines()[0].strip()[:200]


def _list_avds(
    emulator: Path | None,
    runner: CommandRunner,
    timeout: int,
) -> list[str]:
    if emulator is None:
        return []
    result = runner([str(emulator), "-list-avds"], timeout, None)
    if result.returncode != 0:
        return []
    return sorted(
        {
            line.strip()
            for line in result.output.splitlines()
            if APPROVED_PROFILE_PATTERN.fullmatch(line.strip())
        },
        key=str.casefold,
    )


def _avd_home() -> Path:
    if value := os.environ.get("ANDROID_AVD_HOME"):
        return Path(value).expanduser().resolve()
    return (Path.home() / ".android" / "avd").resolve()


def _avd_config_path(avd_name: str) -> Path:
    avd_home = _avd_home()
    pointer = avd_home / f"{avd_name}.ini"
    if pointer.is_file():
        pointer_values = _read_avd_config(pointer)
        path_value = pointer_values.get("path")
        if path_value:
            candidate = Path(path_value).expanduser().resolve()
            if candidate.is_dir():
                return candidate / "config.ini"
    return avd_home / f"{avd_name}.avd" / "config.ini"


def _read_avd_config(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _profile_details(avd_name: str) -> dict:
    config_path = _avd_config_path(avd_name)
    config = _read_avd_config(config_path)
    system_image = config.get("image.sysdir.1")
    api_match = re.search(r"android-(\d+)", system_image or "")
    android_api = api_match.group(1) if api_match else None
    return {
        "avd_name": avd_name,
        "config_path": str(config_path),
        "system_image": system_image,
        "android_api": android_api,
        "android_version": config.get("android.api"),
        "architecture": config.get("hw.cpu.arch"),
        "play_store_enabled": (
            config.get("PlayStore.enabled", "false").casefold() == "true"
        ),
    }


def _selected_profile(database_path: Path) -> dict | None:
    with connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT * FROM sandbox_profiles
            WHERE is_selected = 1
            LIMIT 1
            """
        ).fetchone()
    return dict(row) if row else None


def select_profile(
    settings: Settings,
    avd_name: str,
    runner: CommandRunner | None = None,
) -> dict:
    if not APPROVED_PROFILE_PATTERN.fullmatch(avd_name):
        raise SandboxError("The selected emulator profile name is invalid.")
    command_runner = runner or _run_command
    tools = discover_tools()
    available_avds = _list_avds(
        tools.emulator,
        command_runner,
        settings.sandbox_command_timeout_seconds,
    )
    if avd_name not in available_avds:
        raise SandboxProfileNotFoundError(avd_name)
    details = _profile_details(avd_name)
    if not Path(details["config_path"]).is_file():
        raise SandboxError("The selected emulator profile has no readable config.")
    profile_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"avd:{avd_name}"))
    timestamp = _now()
    with connect(settings.database_path) as connection:
        connection.execute(
            "UPDATE sandbox_profiles SET is_selected = 0, updated_at = ?",
            (timestamp,),
        )
        connection.execute(
            """
            INSERT INTO sandbox_profiles (
                id, avd_name, config_path, system_image, android_api,
                android_version, architecture, play_store_enabled,
                is_selected, approved_at, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(avd_name) DO UPDATE SET
                config_path = excluded.config_path,
                system_image = excluded.system_image,
                android_api = excluded.android_api,
                android_version = excluded.android_version,
                architecture = excluded.architecture,
                play_store_enabled = excluded.play_store_enabled,
                is_selected = 1,
                approved_at = excluded.approved_at,
                updated_at = excluded.updated_at,
                clean_snapshot_name = NULL,
                clean_snapshot_verified_at = NULL,
                baseline_package_fingerprint = NULL
            """,
            (
                profile_id,
                avd_name,
                details["config_path"],
                details["system_image"],
                details["android_api"],
                details["android_version"],
                details["architecture"],
                int(details["play_store_enabled"]),
                timestamp,
                timestamp,
                timestamp,
            ),
        )
    record_event(
        settings.database_path,
        "sandbox_profile_selected",
        f"avd_name={avd_name};play_store={details['play_store_enabled']}",
    )
    return _selected_profile(settings.database_path) or {}


def _windows_firewall_check(
    emulator_path: Path | None,
    runner: CommandRunner,
    timeout: int,
) -> tuple[CheckStatus, str, str | None, str | None]:
    if platform.system() != "Windows":
        return (
            "blocked",
            "Automatic network-isolation verification is currently available "
            "only on Windows.",
            "Configure an OS firewall policy that blocks the emulator from "
            "host and private ranges, then add a platform verifier.",
            platform.system(),
        )
    if emulator_path is None:
        return (
            "not_checked",
            "Network isolation cannot be checked until the emulator is installed.",
            "Install Android Emulator from Android Studio SDK Manager.",
            None,
        )
    script = (
        f"$rules = Get-NetFirewallRule -Group '{FIREWALL_GROUP}' "
        "-Enabled True -Direction Outbound -Action Block "
        "-ErrorAction SilentlyContinue; "
        "$items = foreach ($rule in $rules) { "
        "$app = $rule | Get-NetFirewallApplicationFilter; "
        "$address = $rule | Get-NetFirewallAddressFilter; "
        "[pscustomobject]@{ Program=$app.Program; "
        "RemoteAddress=@($address.RemoteAddress) } }; "
        "$items | ConvertTo-Json -Compress"
    )
    result = runner(
        [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        timeout,
        None,
    )
    if result.returncode != 0:
        return (
            "blocked",
            "Windows Firewall isolation rules could not be verified.",
            f"Create enabled outbound block rules in the '{FIREWALL_GROUP}' "
            "group for the Android emulator.",
            result.output[:500] or None,
        )
    try:
        parsed = json.loads(result.output) if result.output.strip() else []
    except json.JSONDecodeError:
        parsed = []
    rules = parsed if isinstance(parsed, list) else [parsed]
    covered: set[str] = set()
    expected_program = os.path.normcase(str(emulator_path.resolve()))
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        program = rule.get("Program")
        if not program or os.path.normcase(str(Path(program).resolve())) != expected_program:
            continue
        addresses = rule.get("RemoteAddress") or []
        if isinstance(addresses, str):
            addresses = [addresses]
        covered.update(str(item).casefold() for item in addresses)
    missing = sorted(REQUIRED_PRIVATE_RANGES - covered)
    if missing:
        return (
            "blocked",
            "The emulator is not blocked from every required host and private "
            "network range.",
            f"Add the missing outbound block ranges to '{FIREWALL_GROUP}': "
            + ", ".join(missing),
            ", ".join(sorted(covered)) or "No matching rules",
        )
    return (
        "passed",
        "Windows Firewall blocks the emulator from host, link-local, and "
        "private network ranges.",
        None,
        ", ".join(sorted(covered)),
    )


def _stale_locks(profile: dict | None) -> list[Path]:
    if not profile:
        return []
    avd_directory = Path(profile["config_path"]).parent
    if not avd_directory.is_dir():
        return []
    return sorted(
        [
            path
            for path in avd_directory.glob("*.lock")
            if path.exists()
        ]
    )


def _persist_run(
    settings: Settings,
    checks: list[dict],
    host: dict,
    tool_versions: dict,
    profile: dict | None,
) -> dict:
    timestamp = _now()
    run_id = str(uuid.uuid4())
    statuses = {item["key"]: item["status"] for item in checks}
    installation_enabled = all(
        statuses.get(key) == "passed" for key in MANDATORY_CHECKS
    )
    status = "ready" if installation_enabled else "blocked"
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO sandbox_readiness_runs (
                id, status, profile_id, installation_enabled,
                host_json, tool_versions_json, started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                status,
                profile["id"] if profile else None,
                int(installation_enabled),
                json.dumps(host, sort_keys=True),
                json.dumps(tool_versions, sort_keys=True),
                timestamp,
                timestamp,
            ),
        )
        connection.executemany(
            """
            INSERT INTO sandbox_readiness_checks (
                id, run_id, check_key, category, label, status,
                detail, repair_guidance, detected_value, checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    str(uuid.uuid4()),
                    run_id,
                    item["key"],
                    item["category"],
                    item["label"],
                    item["status"],
                    item["detail"],
                    item["repair_guidance"],
                    item["detected_value"],
                    timestamp,
                )
                for item in checks
            ],
        )
    record_event(
        settings.database_path,
        "sandbox_readiness_checked",
        f"run_id={run_id};status={status};profile="
        f"{profile['avd_name'] if profile else 'none'}",
    )
    return sandbox_workspace(settings.database_path, run_id=run_id)


def scan_sandbox(
    settings: Settings,
    runner: CommandRunner | None = None,
    *,
    memory_bytes: int | None = None,
    disk_bytes: int | None = None,
) -> dict:
    command_runner = runner or _run_command
    tools = discover_tools()
    timeout = settings.sandbox_command_timeout_seconds
    total_memory = (
        _physical_memory_bytes() if memory_bytes is None else memory_bytes
    )
    free_disk = (
        shutil.disk_usage(settings.data_directory).free
        if disk_bytes is None
        else disk_bytes
    )
    system_name = platform.system()
    checks: list[dict] = []
    checks.append(
        _check(
            "host-os",
            "host",
            "Supported host",
            "passed" if system_name in {"Windows", "Linux", "Darwin"} else "blocked",
            f"{system_name or 'Unknown'} host detected.",
            (
                None
                if system_name in {"Windows", "Linux", "Darwin"}
                else "Use a supported Windows, Linux, or macOS workstation."
            ),
            platform.platform(),
        )
    )
    checks.append(
        _check(
            "host-ram",
            "host",
            "Available memory capacity",
            (
                "passed"
                if total_memory is not None
                and total_memory >= settings.sandbox_minimum_ram_bytes
                else "blocked"
            ),
            (
                f"{_format_bytes(total_memory)} physical RAM detected."
                if total_memory is not None
                else "Physical RAM could not be measured."
            ),
            (
                None
                if total_memory is not None
                and total_memory >= settings.sandbox_minimum_ram_bytes
                else f"Use a workstation with at least "
                f"{_format_bytes(settings.sandbox_minimum_ram_bytes)} RAM."
            ),
            _format_bytes(total_memory),
        )
    )
    checks.append(
        _check(
            "host-disk",
            "host",
            "Sandbox disk capacity",
            (
                "passed"
                if free_disk >= settings.sandbox_minimum_disk_bytes
                else "blocked"
            ),
            f"{_format_bytes(free_disk)} free in local application storage.",
            (
                None
                if free_disk >= settings.sandbox_minimum_disk_bytes
                else f"Free at least "
                f"{_format_bytes(settings.sandbox_minimum_disk_bytes)} "
                "before creating an emulator."
            ),
            _format_bytes(free_disk),
        )
    )
    tool_specs = [
        (
            "android-sdk",
            "Android SDK",
            tools.sdk_root,
            "Install Android Studio and the Android SDK.",
        ),
        (
            "adb-tool",
            "ADB",
            tools.adb,
            "Install Android SDK Platform-Tools.",
        ),
        (
            "emulator-tool",
            "Android Emulator",
            tools.emulator,
            "Install Android Emulator from Android Studio SDK Manager.",
        ),
        (
            "avdmanager-tool",
            "AVD Manager",
            tools.avdmanager,
            "Install the latest Android SDK Command-Line Tools.",
        ),
    ]
    for key, label, path, guidance in tool_specs:
        checks.append(
            _check(
                key,
                "tools",
                label,
                "passed" if path else "blocked",
                f"Detected at {path}." if path else f"{label} was not detected.",
                None if path else guidance,
                str(path) if path else None,
            )
        )
    tool_versions = {
        "adb": _version(tools.adb, ["version"], command_runner, timeout),
        "emulator": _version(
            tools.emulator, ["-version"], command_runner, timeout
        ),
        "avdmanager": _version(
            tools.avdmanager, ["--version"], command_runner, timeout
        ),
    }
    if tools.emulator:
        acceleration = command_runner(
            [str(tools.emulator), "-accel-check"],
            timeout,
            None,
        )
        accel_ready = acceleration.returncode == 0 and bool(
            re.search(r"\b(usable|installed)\b", acceleration.output, re.I)
        )
        checks.append(
            _check(
                "virtualization",
                "host",
                "Hardware virtualization",
                "passed" if accel_ready else "blocked",
                (
                    acceleration.output[:500]
                    or "The emulator acceleration check returned no detail."
                ),
                (
                    None
                    if accel_ready
                    else "Enable CPU virtualization and Windows Hypervisor "
                    "Platform, then restart the workstation."
                ),
                acceleration.output[:500] or None,
            )
        )
    else:
        checks.append(
            _check(
                "virtualization",
                "host",
                "Hardware virtualization",
                "not_checked",
                "Virtualization cannot be checked until Android Emulator is installed.",
                "Install Android Emulator, then run the checks again.",
            )
        )
    avd_names = _list_avds(tools.emulator, command_runner, timeout)
    profiles = [_profile_details(name) for name in avd_names]
    profile = _selected_profile(settings.database_path)
    profile_available = bool(profile and profile["avd_name"] in avd_names)
    checks.append(
        _check(
            "approved-profile",
            "profile",
            "Approved disposable profile",
            "passed" if profile_available else "blocked",
            (
                f"{profile['avd_name']} is selected and available."
                if profile_available
                else (
                    "The approved profile is no longer available."
                    if profile
                    else "No emulator profile has been approved."
                )
            ),
            (
                None
                if profile_available
                else (
                    "Create an Android Virtual Device in Android Studio, then "
                    "select it here as the disposable analysis profile."
                )
            ),
            profile["avd_name"] if profile else None,
        )
    )
    play_store_enabled = bool(profile and profile["play_store_enabled"])
    checks.append(
        _check(
            "disposable-image",
            "profile",
            "Account-safe system image",
            (
                "passed"
                if profile_available and not play_store_enabled
                else ("blocked" if profile_available else "not_checked")
            ),
            (
                "The selected image does not include Google Play."
                if profile_available and not play_store_enabled
                else (
                    "The selected image includes Google Play and must not be "
                    "used for evidence execution."
                    if profile_available
                    else "Select a profile before checking its image."
                )
            ),
            (
                None
                if profile_available and not play_store_enabled
                else "Select a clean AOSP or Google APIs image without the Play Store."
            ),
            profile["system_image"] if profile else None,
        )
    )
    lock_paths = _stale_locks(profile if profile_available else None)
    checks.append(
        _check(
            "stale-locks",
            "profile",
            "Emulator lock state",
            (
                "passed"
                if profile_available and not lock_paths
                else ("blocked" if lock_paths else "not_checked")
            ),
            (
                "No stale emulator lock files were detected."
                if profile_available and not lock_paths
                else (
                    f"{len(lock_paths)} lock file(s) require review."
                    if lock_paths
                    else "Select an available profile before checking locks."
                )
            ),
            (
                "Close every emulator instance. Remove stale locks only after "
                "confirming no emulator process is running."
                if lock_paths
                else None
            ),
            ", ".join(str(path) for path in lock_paths) or None,
        )
    )
    firewall_status, firewall_detail, firewall_repair, firewall_value = (
        _windows_firewall_check(tools.emulator, command_runner, timeout)
    )
    checks.append(
        _check(
            "network-isolation",
            "isolation",
            "Host and private network isolation",
            firewall_status,
            firewall_detail,
            firewall_repair,
            firewall_value,
        )
    )
    baseline_verified = bool(
        profile_available
        and profile
        and profile["clean_snapshot_verified_at"]
        and profile["baseline_package_fingerprint"]
    )
    baseline_status: CheckStatus = (
        "passed"
        if baseline_verified
        else ("blocked" if profile_available else "not_checked")
    )
    for key, label, detail in (
        (
            "account-hygiene",
            "No personal or police accounts",
            "The clean baseline was verified with no Android accounts.",
        ),
        (
            "third-party-apps",
            "No retained third-party apps",
            "The clean baseline contained no third-party packages.",
        ),
        (
            "clean-reset",
            "Clean snapshot restore",
            "The clean snapshot removed a post-snapshot reset marker.",
        ),
    ):
        checks.append(
            _check(
                key,
                "reset",
                label,
                baseline_status,
                (
                    detail
                    if baseline_verified
                    else (
                        "A clean reset has not been verified for this profile."
                        if profile_available
                        else "Select an available profile before verifying a clean reset."
                    )
                ),
                (
                    None
                    if baseline_verified
                    else "Verify a clean reset after the prerequisite and "
                    "network-isolation checks pass."
                ),
                (
                    profile["clean_snapshot_verified_at"]
                    if baseline_verified and profile
                    else None
                ),
            )
        )
    host = {
        "platform": platform.platform(),
        "physical_memory_bytes": total_memory,
        "free_disk_bytes": free_disk,
    }
    workspace = _persist_run(
        settings,
        checks,
        host,
        tool_versions,
        profile if profile_available else None,
    )
    workspace["profiles"] = profiles
    return workspace


def _profile_response(row: dict | None) -> dict | None:
    if not row:
        return None
    return {
        "id": row["id"],
        "avd_name": row["avd_name"],
        "config_path": row["config_path"],
        "system_image": row["system_image"],
        "android_api": row["android_api"],
        "android_version": row["android_version"],
        "architecture": row["architecture"],
        "play_store_enabled": bool(row["play_store_enabled"]),
        "selected": bool(row["is_selected"]),
        "approved_at": row["approved_at"],
        "clean_snapshot_name": row["clean_snapshot_name"],
        "clean_snapshot_verified_at": row["clean_snapshot_verified_at"],
    }


def sandbox_workspace(database_path: Path, run_id: str | None = None) -> dict:
    with connect(database_path) as connection:
        run = connection.execute(
            (
                "SELECT * FROM sandbox_readiness_runs WHERE id = ?"
                if run_id
                else "SELECT * FROM sandbox_readiness_runs "
                "ORDER BY started_at DESC LIMIT 1"
            ),
            (run_id,) if run_id else (),
        ).fetchone()
        selected = connection.execute(
            "SELECT * FROM sandbox_profiles WHERE is_selected = 1 LIMIT 1"
        ).fetchone()
        checks = (
            connection.execute(
                """
                SELECT * FROM sandbox_readiness_checks
                WHERE run_id = ?
                ORDER BY
                    CASE category
                        WHEN 'host' THEN 1 WHEN 'tools' THEN 2
                        WHEN 'profile' THEN 3 WHEN 'isolation' THEN 4
                        ELSE 5
                    END,
                    rowid
                """,
                (run["id"],),
            ).fetchall()
            if run
            else []
        )
    if not run:
        return {
            "state": "not_checked",
            "installation_enabled": False,
            "last_checked_at": None,
            "host": {},
            "tool_versions": {},
            "checks": [],
            "profiles": [],
            "selected_profile": _profile_response(dict(selected)) if selected else None,
            "summary": {
                "passed": 0,
                "warning": 0,
                "blocked": 0,
                "not_checked": 0,
            },
        }
    check_items = [
        {
            "key": row["check_key"],
            "category": row["category"],
            "label": row["label"],
            "status": row["status"],
            "detail": row["detail"],
            "repair_guidance": row["repair_guidance"],
            "detected_value": row["detected_value"],
            "checked_at": row["checked_at"],
        }
        for row in checks
    ]
    summary = {
        status: sum(item["status"] == status for item in check_items)
        for status in ("passed", "warning", "blocked", "not_checked")
    }
    return {
        "state": run["status"],
        "installation_enabled": bool(run["installation_enabled"]),
        "last_checked_at": run["completed_at"],
        "host": json.loads(run["host_json"]),
        "tool_versions": json.loads(run["tool_versions_json"]),
        "checks": check_items,
        "profiles": [],
        "selected_profile": _profile_response(dict(selected)) if selected else None,
        "summary": summary,
    }


def sandbox_environment_snapshot(database_path: Path) -> dict | None:
    workspace = sandbox_workspace(database_path)
    if workspace["state"] == "not_checked":
        return None
    return {
        "state": workspace["state"],
        "installation_enabled": workspace["installation_enabled"],
        "checked_at": workspace["last_checked_at"],
        "selected_profile": workspace["selected_profile"],
        "tool_versions": workspace["tool_versions"],
        "checks": [
            {
                "key": item["key"],
                "status": item["status"],
                "detail": item["detail"],
            }
            for item in workspace["checks"]
        ],
    }


def _available_emulator_port() -> int:
    for port in range(5580, 5682, 2):
        sockets: list[socket.socket] = []
        try:
            for candidate in (port, port + 1):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("127.0.0.1", candidate))
                sockets.append(sock)
            return port
        except OSError:
            pass
        finally:
            for sock in sockets:
                sock.close()
    raise SandboxError("No available Android emulator console port was found.")


def _adb(
    adb_path: Path,
    serial: str,
    arguments: list[str],
    runner: CommandRunner,
    timeout: int,
) -> CommandResult:
    return runner(
        [str(adb_path), "-s", serial, *arguments],
        timeout,
        None,
    )


def verify_clean_reset(
    settings: Settings,
    runner: CommandRunner | None = None,
    *,
    cancelled: CancelledCallback | None = None,
    progress: ProgressCallback | None = None,
) -> dict:
    command_runner = runner or _run_command
    is_cancelled = cancelled or (lambda: False)
    report_progress = progress or (lambda _value, _message: None)
    report_progress(5, "Checking sandbox prerequisites.")
    preflight = scan_sandbox(settings, command_runner)
    statuses = {item["key"]: item["status"] for item in preflight["checks"]}
    missing = sorted(
        key for key in RESET_PREREQUISITES if statuses.get(key) != "passed"
    )
    if missing:
        raise SandboxError(
            "Clean reset is blocked until these checks pass: "
            + ", ".join(missing)
        )
    if is_cancelled():
        raise SandboxResetCancelled()
    profile = _selected_profile(settings.database_path)
    tools = discover_tools()
    if not profile or not tools.emulator or not tools.adb:
        raise SandboxError("The approved emulator profile or Android tools are unavailable.")
    port = _available_emulator_port()
    serial = f"emulator-{port}"
    snapshot_name = "apk-evidence-clean"
    log_directory = settings.sandbox_directory or settings.data_directory / "sandbox"
    log_directory.mkdir(parents=True, exist_ok=True)
    log_path = log_directory / "reset-verification.log"
    arguments = [
        str(tools.emulator),
        "-avd",
        profile["avd_name"],
        "-port",
        str(port),
        "-wipe-data",
        "-no-snapshot-load",
        "-no-snapshot-save",
        "-no-boot-anim",
        "-no-audio",
        "-no-metrics",
        "-camera-back",
        "none",
        "-camera-front",
        "none",
        "-gpu",
        "swiftshader_indirect",
    ]
    process: subprocess.Popen[str] | None = None
    try:
        report_progress(15, "Starting the approved disposable emulator.")
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(
                arguments,
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                cwd=str(log_directory),
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
        deadline = time.monotonic() + settings.sandbox_boot_timeout_seconds
        while time.monotonic() < deadline:
            if is_cancelled():
                raise SandboxResetCancelled()
            if process.poll() is not None:
                raise SandboxError(
                    "The Android emulator stopped before the clean reset completed."
                )
            boot = _adb(
                tools.adb,
                serial,
                ["shell", "getprop", "sys.boot_completed"],
                command_runner,
                settings.sandbox_command_timeout_seconds,
            )
            if boot.returncode == 0 and boot.output.strip() == "1":
                break
            time.sleep(2)
        else:
            raise SandboxError("The Android emulator did not finish booting in time.")
        report_progress(50, "Checking accounts and retained applications.")
        if is_cancelled():
            raise SandboxResetCancelled()
        accounts = _adb(
            tools.adb,
            serial,
            ["shell", "dumpsys", "account"],
            command_runner,
            settings.sandbox_command_timeout_seconds,
        )
        if accounts.returncode != 0:
            raise SandboxError("Android account state could not be read.")
        if re.search(r"Account\s*\{", accounts.output):
            raise SandboxError(
                "The emulator contains an Android account. Use a new disposable profile."
            )
        packages = _adb(
            tools.adb,
            serial,
            ["shell", "pm", "list", "packages", "-3"],
            command_runner,
            settings.sandbox_command_timeout_seconds,
        )
        if packages.returncode != 0:
            raise SandboxError("Installed Android packages could not be read.")
        package_names = sorted(
            line.removeprefix("package:").strip()
            for line in packages.output.splitlines()
            if line.strip()
        )
        if package_names:
            raise SandboxError(
                "The emulator contains third-party apps and is not a clean baseline."
            )
        report_progress(70, "Saving the clean emulator snapshot.")
        snapshot = _adb(
            tools.adb,
            serial,
            ["emu", "avd", "snapshot", "save", snapshot_name],
            command_runner,
            60,
        )
        if snapshot.returncode != 0 or "OK" not in snapshot.output.upper():
            raise SandboxError("The clean emulator snapshot could not be saved.")
        if is_cancelled():
            raise SandboxResetCancelled()
        report_progress(82, "Testing snapshot restoration.")
        marker_path = "/data/local/tmp/apk-evidence-reset-marker"
        marker = _adb(
            tools.adb,
            serial,
            ["shell", "sh", "-c", f"echo dirty > {marker_path}"],
            command_runner,
            settings.sandbox_command_timeout_seconds,
        )
        if marker.returncode != 0:
            raise SandboxError("The reset marker could not be created.")
        restore = _adb(
            tools.adb,
            serial,
            ["emu", "avd", "snapshot", "load", snapshot_name],
            command_runner,
            60,
        )
        if restore.returncode != 0 or "OK" not in restore.output.upper():
            raise SandboxError("The clean emulator snapshot could not be restored.")
        restore_deadline = time.monotonic() + 60
        while time.monotonic() < restore_deadline:
            if is_cancelled():
                raise SandboxResetCancelled()
            restored_boot = _adb(
                tools.adb,
                serial,
                ["shell", "getprop", "sys.boot_completed"],
                command_runner,
                settings.sandbox_command_timeout_seconds,
            )
            if restored_boot.returncode == 0 and restored_boot.output.strip() == "1":
                break
            time.sleep(1)
        else:
            raise SandboxError(
                "ADB did not return after the clean snapshot was restored."
            )
        marker_check = _adb(
            tools.adb,
            serial,
            [
                "shell",
                "sh",
                "-c",
                (
                    f"if [ -e {marker_path} ]; then "
                    "echo PRESENT; else echo ABSENT; fi"
                ),
            ],
            command_runner,
            settings.sandbox_command_timeout_seconds,
        )
        if marker_check.returncode != 0:
            raise SandboxError("The restored reset marker state could not be read.")
        if marker_check.output.strip() != "ABSENT":
            raise SandboxError(
                "Snapshot restoration did not remove the post-snapshot marker."
            )
        report_progress(95, "Recording the verified clean baseline.")
        fingerprint = hashlib.sha256(
            "\n".join(package_names).encode("utf-8")
        ).hexdigest()
        timestamp = _now()
        with connect(settings.database_path) as connection:
            connection.execute(
                """
                UPDATE sandbox_profiles
                SET clean_snapshot_name = ?,
                    clean_snapshot_verified_at = ?,
                    baseline_package_fingerprint = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    snapshot_name,
                    timestamp,
                    fingerprint,
                    timestamp,
                    profile["id"],
                ),
            )
        record_event(
            settings.database_path,
            "sandbox_clean_reset_verified",
            f"profile={profile['avd_name']};snapshot={snapshot_name}",
        )
    finally:
        if tools.adb:
            _adb(
                tools.adb,
                serial,
                ["emu", "kill"],
                command_runner,
                settings.sandbox_command_timeout_seconds,
            )
        if process and process.poll() is None:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
    report_progress(100, "Clean reset verification completed.")
    return scan_sandbox(settings, command_runner)


@dataclass
class SandboxResetJob:
    id: str
    status: Literal["queued", "running", "completed", "failed", "cancelled"]
    progress: int
    message: str
    error_message: str | None
    created_at: str
    completed_at: str | None
    cancel_event: threading.Event


def reset_job_response(job: SandboxResetJob) -> dict:
    return {
        "id": job.id,
        "status": job.status,
        "progress": job.progress,
        "message": job.message,
        "error_message": job.error_message,
        "created_at": job.created_at,
        "completed_at": job.completed_at,
    }


class SandboxResetManager:
    def __init__(
        self,
        settings: Settings,
        verifier: Callable[..., dict] | None = None,
    ) -> None:
        self.settings = settings
        self.verifier = verifier or verify_clean_reset
        self.executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="sandbox-reset",
        )
        self.lock = threading.Lock()
        self.jobs: dict[str, SandboxResetJob] = {}

    def create(self) -> dict:
        with self.lock:
            active = next(
                (
                    job
                    for job in self.jobs.values()
                    if job.status in {"queued", "running"}
                ),
                None,
            )
            if active:
                return reset_job_response(active)
            job = SandboxResetJob(
                id=str(uuid.uuid4()),
                status="queued",
                progress=0,
                message="Clean reset verification is queued.",
                error_message=None,
                created_at=_now(),
                completed_at=None,
                cancel_event=threading.Event(),
            )
            self.jobs[job.id] = job
        self.executor.submit(self._run, job.id)
        return reset_job_response(job)

    def get(self, job_id: str) -> dict:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                raise KeyError(job_id)
            return reset_job_response(job)

    def cancel(self, job_id: str) -> dict:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                raise KeyError(job_id)
            if job.status in {"queued", "running"}:
                job.cancel_event.set()
                job.message = "Cancellation requested."
            return reset_job_response(job)

    def _update(self, job_id: str, value: int, message: str) -> None:
        with self.lock:
            job = self.jobs[job_id]
            job.progress = value
            job.message = message

    def _run(self, job_id: str) -> None:
        with self.lock:
            job = self.jobs[job_id]
            if job.cancel_event.is_set():
                job.status = "cancelled"
                job.message = "Clean reset verification was cancelled."
                job.completed_at = _now()
                return
            job.status = "running"
            job.message = "Starting clean reset verification."
        try:
            self.verifier(
                self.settings,
                cancelled=job.cancel_event.is_set,
                progress=lambda value, message: self._update(
                    job_id,
                    value,
                    message,
                ),
            )
        except SandboxResetCancelled:
            with self.lock:
                job.status = "cancelled"
                job.message = "Clean reset verification was cancelled."
                job.completed_at = _now()
        except Exception as error:
            with self.lock:
                job.status = "failed"
                job.progress = 100
                job.message = "Clean reset verification failed."
                job.error_message = str(error)
                job.completed_at = _now()
            record_event(
                self.settings.database_path,
                "sandbox_clean_reset_failed",
                f"job_id={job_id};error={type(error).__name__}",
            )
        else:
            with self.lock:
                job.status = "completed"
                job.progress = 100
                job.message = "Clean reset verification completed."
                job.completed_at = _now()

    def shutdown(self) -> None:
        with self.lock:
            for job in self.jobs.values():
                if job.status in {"queued", "running"}:
                    job.cancel_event.set()
        self.executor.shutdown(wait=True, cancel_futures=True)
