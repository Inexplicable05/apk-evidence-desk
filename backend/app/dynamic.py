from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Literal, Protocol

from .audit import record_event
from .config import Settings
from .db import connect
from .sandbox import (
    CommandRunner,
    SandboxError,
    _adb,
    _available_emulator_port,
    _run_command,
    _selected_profile,
    discover_tools,
    sandbox_workspace,
    scan_sandbox,
)

TERMINAL_STATUSES = {
    "completed",
    "partial",
    "failed",
    "cancelled",
    "timed_out",
}
COLLECTOR_NAMES = (
    "logcat",
    "processes_services",
    "permissions_appops",
    "network_pcap",
    "screenshots",
    "screen_recording",
    "filesystem_diff",
    "loaded_code",
)
PACKAGE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")


class DynamicRunError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class DynamicRunNotFoundError(LookupError):
    pass


class DynamicSampleNotFoundError(LookupError):
    pass


class DynamicArtifactNotFoundError(LookupError):
    pass


class DynamicArtifactIntegrityError(RuntimeError):
    pass


class DynamicRunCancelled(RuntimeError):
    pass


class DynamicRunTimedOut(RuntimeError):
    pass


@dataclass(frozen=True)
class DynamicContext:
    run_id: str
    sample_id: str
    apk_path: Path
    output_directory: Path
    package_name: str
    launcher_activity: str | None
    profile: dict[str, Any]
    timeout_seconds: int
    artifact_limit_bytes: int
    screen_record_seconds: int


@dataclass(frozen=True)
class CollectedArtifact:
    artifact_type: str
    path: Path
    mime_type: str


@dataclass(frozen=True)
class ExecutionResult:
    status: Literal["completed", "partial", "failed", "cancelled", "timed_out"]
    cleanup_status: Literal["restored", "failed"]
    summary: dict[str, Any]
    collectors: dict[str, tuple[str, str]]
    events: list[dict[str, Any]]
    artifacts: list[CollectedArtifact]
    error_code: str | None = None
    error_message: str | None = None


ProgressCallback = Callable[[int, str, str], None]
CancelledCallback = Callable[[], bool]


class DynamicExecutor(Protocol):
    def __call__(
        self,
        context: DynamicContext,
        cancelled: CancelledCallback,
        progress: ProgressCallback,
    ) -> ExecutionResult: ...


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def _safe_output_directory(settings: Settings, sample: sqlite3.Row, run_id: str) -> Path:
    evidence_root = settings.evidence_directory.resolve()
    apk_path = Path(sample["evidence_path"] or "").resolve()
    if not apk_path.is_file() or not apk_path.is_relative_to(evidence_root):
        raise DynamicRunError(
            "evidence_missing",
            "The preserved APK evidence file is unavailable.",
        )
    case_directory = Path(sample["case_evidence_path"] or "").resolve()
    if not case_directory.is_dir() or not case_directory.is_relative_to(evidence_root):
        raise DynamicRunError(
            "evidence_path_invalid",
            "The case evidence directory is unavailable.",
        )
    output = (case_directory / "dynamic" / run_id).resolve()
    if not output.is_relative_to(case_directory):
        raise DynamicRunError(
            "output_path_invalid",
            "The dynamic evidence path is outside the case directory.",
        )
    output.mkdir(parents=True, exist_ok=False)
    return output


def _identity_from_sample(row: sqlite3.Row) -> tuple[str, str | None]:
    result = json.loads(row["result_json"]) if row["result_json"] else {}
    identity = result.get("identity") or {}
    package_name = identity.get("package_name")
    launcher = identity.get("main_activity")
    if not isinstance(package_name, str) or not PACKAGE_PATTERN.fullmatch(
        package_name
    ):
        raise DynamicRunError(
            "package_identity_missing",
            "Static analysis did not produce a valid Android package name.",
        )
    if launcher is not None and not isinstance(launcher, str):
        launcher = None
    return package_name, launcher


def _sample(database_path: Path, sample_id: str) -> sqlite3.Row:
    with connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT
                s.*, c.case_number, c.title AS case_title,
                c.evidence_path AS case_evidence_path,
                j.result_json
            FROM samples s
            JOIN cases c ON c.id = s.case_id
            LEFT JOIN static_analysis_jobs j
                ON j.id = (
                    SELECT latest.id
                    FROM static_analysis_jobs latest
                    WHERE latest.sample_id = s.id
                      AND latest.status IN ('completed', 'partial')
                    ORDER BY latest.created_at DESC
                    LIMIT 1
                )
            WHERE s.id = ?
            """,
            (sample_id,),
        ).fetchone()
    if row is None:
        raise DynamicSampleNotFoundError(sample_id)
    return row


def _run_response(connection: sqlite3.Connection, row: sqlite3.Row) -> dict:
    collectors = [
        {
            "name": item["collector_name"],
            "status": item["status"],
            "detail": item["detail"],
            "started_at": item["started_at"],
            "completed_at": item["completed_at"],
        }
        for item in connection.execute(
            """
            SELECT * FROM dynamic_collectors
            WHERE run_id = ?
            ORDER BY rowid
            """,
            (row["id"],),
        ).fetchall()
    ]
    events = [
        {
            "id": item["id"],
            "event_type": item["event_type"],
            "category": item["category"],
            "source": item["source"],
            "confidence": item["confidence"],
            "claim_label": item["claim_label"],
            "detail": json.loads(item["detail_json"]),
            "observed_at": item["observed_at"],
        }
        for item in connection.execute(
            """
            SELECT * FROM dynamic_events
            WHERE run_id = ?
            ORDER BY observed_at, id
            """,
            (row["id"],),
        ).fetchall()
    ]
    artifacts = [
        {
            "id": item["id"],
            "artifact_type": item["artifact_type"],
            "filename": item["filename"],
            "local_path": item["evidence_path"],
            "mime_type": item["mime_type"],
            "sha256": item["sha256"],
            "file_size": item["file_size"],
            "claim_label": item["claim_label"],
            "created_at": item["created_at"],
        }
        for item in connection.execute(
            """
            SELECT * FROM dynamic_artifacts
            WHERE run_id = ?
            ORDER BY artifact_type, filename
            """,
            (row["id"],),
        ).fetchall()
    ]
    return {
        "id": row["id"],
        "sample_id": row["sample_id"],
        "status": row["status"],
        "progress": row["progress"],
        "message": row["message"],
        "error_code": row["error_code"],
        "error_message": row["error_message"],
        "package_name": row["package_name"],
        "launcher_activity": row["launcher_activity"],
        "run_timeout_seconds": row["run_timeout_seconds"],
        "artifact_limit_bytes": row["artifact_limit_bytes"],
        "cleanup_status": row["cleanup_status"],
        "environment": json.loads(row["environment_json"]),
        "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "collectors": collectors,
        "events": events,
        "artifacts": artifacts,
    }


def get_dynamic_run(database_path: Path, run_id: str) -> dict:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM dynamic_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise DynamicRunNotFoundError(run_id)
        return _run_response(connection, row)


def dynamic_artifact(
    database_path: Path,
    artifact_id: str,
) -> tuple[Path, str, str]:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM dynamic_artifacts WHERE id = ?",
            (artifact_id,),
        ).fetchone()
    if row is None:
        raise DynamicArtifactNotFoundError(artifact_id)
    path = Path(row["evidence_path"])
    if (
        not path.is_file()
        or path.stat().st_size != row["file_size"]
        or _sha256(path) != row["sha256"]
    ):
        raise DynamicArtifactIntegrityError(
            "The preserved dynamic artifact failed its integrity check."
        )
    return path, row["mime_type"], row["filename"]


def list_dynamic_workspace(settings: Settings) -> dict:
    sandbox = sandbox_workspace(settings.database_path)
    with connect(settings.database_path) as connection:
        rows = connection.execute(
            """
            SELECT
                s.id AS sample_id, s.case_id, s.apk_filename, s.sha256,
                s.static_status, s.dynamic_status,
                c.case_number, c.title AS case_title
            FROM samples s
            JOIN cases c ON c.id = s.case_id
            WHERE c.case_status = 'active'
            ORDER BY c.updated_at DESC, s.created_at DESC
            """
        ).fetchall()
        samples = []
        all_runs = []
        for row in rows:
            run_rows = connection.execute(
                """
                SELECT * FROM dynamic_runs
                WHERE sample_id = ?
                ORDER BY created_at DESC
                """,
                (row["sample_id"],),
            ).fetchall()
            runs = [_run_response(connection, run) for run in run_rows]
            all_runs.extend(runs)
            samples.append(
                {
                    "sample_id": row["sample_id"],
                    "case_id": row["case_id"],
                    "case_number": row["case_number"],
                    "case_title": row["case_title"],
                    "apk_filename": row["apk_filename"],
                    "sha256": row["sha256"],
                    "static_status": row["static_status"],
                    "dynamic_status": row["dynamic_status"],
                    "runs": runs,
                }
            )
    return {
        "sandbox_state": sandbox["state"],
        "installation_enabled": sandbox["installation_enabled"],
        "samples": samples,
        "summary": {
            "sample_count": len(samples),
            "run_count": len(all_runs),
            "active_count": sum(
                run["status"] not in TERMINAL_STATUSES for run in all_runs
            ),
            "observed_event_count": sum(len(run["events"]) for run in all_runs),
        },
    }


def _write_command_text(
    path: Path,
    arguments: list[str],
    timeout: int,
    runner: CommandRunner,
) -> bool:
    result = runner(arguments, timeout, None)
    path.write_text(result.output + "\n", encoding="utf-8")
    return result.returncode == 0


def _capture_binary(arguments: list[str], path: Path, timeout: int) -> bool:
    try:
        with path.open("wb") as output:
            completed = subprocess.run(
                arguments,
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
        return completed.returncode == 0 and path.stat().st_size > 0
    except (OSError, subprocess.TimeoutExpired):
        path.unlink(missing_ok=True)
        return False


def _parse_logcat(path: Path, package_name: str) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    events = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        lowered = line.casefold()
        if package_name.casefold() not in lowered and "fatal exception" not in lowered:
            continue
        if "fatal exception" in lowered or "fatal signal" in lowered:
            events.append(
                {
                    "event_type": "application_crash",
                    "category": "lifecycle",
                    "source": "logcat",
                    "confidence": "high",
                    "detail": {"line": line[:2000]},
                }
            )
        elif "permission denial" in lowered:
            events.append(
                {
                    "event_type": "permission_denial",
                    "category": "permissions",
                    "source": "logcat",
                    "confidence": "high",
                    "detail": {"line": line[:2000]},
                }
            )
    return events[:200]


APP_OP_CATEGORIES = {
    "READ_SMS": "sms",
    "SEND_SMS": "sms",
    "READ_CONTACTS": "contacts",
    "WRITE_CONTACTS": "contacts",
    "FINE_LOCATION": "location",
    "COARSE_LOCATION": "location",
    "CAMERA": "camera",
    "RECORD_AUDIO": "microphone",
    "READ_CLIPBOARD": "clipboard",
    "WRITE_CLIPBOARD": "clipboard",
    "READ_DEVICE_IDENTIFIERS": "device_id",
}


def _parse_appops(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    events = []
    pattern = re.compile(r"^\s*([A-Z_]+):\s*(.+)$")
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = pattern.match(line)
        if not match or match.group(1) not in APP_OP_CATEGORIES:
            continue
        detail = match.group(2)
        if not re.search(r"\b(allow|foreground|time=|rejectTime=)\b", detail):
            continue
        events.append(
            {
                "event_type": "observable_api_access",
                "category": APP_OP_CATEGORIES[match.group(1)],
                "source": "appops",
                "confidence": "medium",
                "detail": {"operation": match.group(1), "state": detail[:1000]},
            }
        )
    return events


def _pcap_network_events(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.stat().st_size < 24:
        return []
    data = path.read_bytes()
    magic = data[:4]
    endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"M<\xb2\xa1"} else ">"
    if magic not in {
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"M<\xb2\xa1",
        b"\xa1\xb2<M",
    }:
        return []
    offset = 24
    destinations: set[tuple[str, int, str]] = set()
    dns_queries: set[str] = set()
    while offset + 16 <= len(data):
        _, _, included, _ = struct.unpack_from(f"{endian}IIII", data, offset)
        offset += 16
        packet = data[offset : offset + included]
        offset += included
        if len(packet) < 34 or packet[12:14] != b"\x08\x00":
            continue
        ip_offset = 14
        header_length = (packet[ip_offset] & 0x0F) * 4
        if len(packet) < ip_offset + header_length + 8:
            continue
        protocol_number = packet[ip_offset + 9]
        if protocol_number not in {6, 17}:
            continue
        destination = ".".join(str(value) for value in packet[ip_offset + 16 : ip_offset + 20])
        transport = ip_offset + header_length
        source_port, destination_port = struct.unpack_from("!HH", packet, transport)
        protocol = "tcp" if protocol_number == 6 else "udp"
        destinations.add((destination, destination_port, protocol))
        if protocol_number == 17 and (source_port == 53 or destination_port == 53):
            dns_offset = transport + 8
            if len(packet) > dns_offset + 12:
                cursor = dns_offset + 12
                labels = []
                while cursor < len(packet):
                    length = packet[cursor]
                    cursor += 1
                    if length == 0:
                        break
                    if length > 63 or cursor + length > len(packet):
                        labels = []
                        break
                    labels.append(
                        packet[cursor : cursor + length].decode(
                            "ascii",
                            errors="ignore",
                        )
                    )
                    cursor += length
                if labels:
                    dns_queries.add(".".join(labels))
    events = [
        {
            "event_type": "network_destination",
            "category": "network",
            "source": "network_pcap",
            "confidence": "medium",
            "detail": {
                "destination": address,
                "port": port,
                "protocol": protocol,
                "tls_likely": port == 443,
                "proxy_visible": False,
            },
        }
        for address, port, protocol in sorted(destinations)
    ]
    events.extend(
        {
            "event_type": "dns_query",
            "category": "network",
            "source": "network_pcap",
            "confidence": "high",
            "detail": {"query": query},
        }
        for query in sorted(dns_queries)
    )
    return events[:1000]


def _default_execute(
    context: DynamicContext,
    cancelled: CancelledCallback,
    progress: ProgressCallback,
) -> ExecutionResult:
    tools = discover_tools()
    if not tools.adb or not tools.emulator:
        raise DynamicRunError(
            "android_tools_missing",
            "ADB or Android Emulator is unavailable.",
        )
    runner = _run_command
    port = _available_emulator_port()
    serial = f"emulator-{port}"
    deadline = time.monotonic() + context.timeout_seconds
    output = context.output_directory
    pcap_path = output / "network.pcap"
    logcat_path = output / "logcat.txt"
    emulator_log = output / "emulator.log"
    emulator_process: subprocess.Popen[str] | None = None
    logcat_process: subprocess.Popen[str] | None = None
    screen_record_process: subprocess.Popen[bytes] | None = None
    cleanup_status: Literal["restored", "failed"] = "failed"
    termination_status: Literal["cancelled", "timed_out"] | None = None
    failure: DynamicRunError | None = None
    collectors = {
        name: ("pending", "Collector did not start.") for name in COLLECTOR_NAMES
    }
    events: list[dict[str, Any]] = []
    partial_reasons: list[str] = []

    def check_stop() -> None:
        if cancelled():
            raise DynamicRunCancelled()
        if time.monotonic() >= deadline:
            raise DynamicRunTimedOut()

    try:
        progress(8, "preparing", "Starting the clean Android sandbox.")
        with emulator_log.open("w", encoding="utf-8") as log:
            emulator_process = subprocess.Popen(
                [
                    str(tools.emulator),
                    "-avd",
                    context.profile["avd_name"],
                    "-port",
                    str(port),
                    "-snapshot",
                    context.profile["clean_snapshot_name"],
                    "-no-snapshot-save",
                    "-no-boot-anim",
                    "-no-audio",
                    "-no-metrics",
                    "-camera-back",
                    "none",
                    "-camera-front",
                    "none",
                    "-tcpdump",
                    str(pcap_path),
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
        while True:
            check_stop()
            if emulator_process.poll() is not None:
                raise DynamicRunError(
                    "emulator_start_failed",
                    "The Android emulator stopped before boot completed.",
                )
            boot = _adb(
                tools.adb,
                serial,
                ["shell", "getprop", "sys.boot_completed"],
                runner,
                10,
            )
            if boot.returncode == 0 and boot.output.strip() == "1":
                break
            time.sleep(2)
        accounts = _adb(
            tools.adb,
            serial,
            ["shell", "dumpsys", "account"],
            runner,
            15,
        )
        third_party = _adb(
            tools.adb,
            serial,
            ["shell", "pm", "list", "packages", "-3"],
            runner,
            15,
        )
        if (
            accounts.returncode != 0
            or third_party.returncode != 0
            or re.search(r"Account\s*\{", accounts.output)
            or any(line.strip() for line in third_party.output.splitlines())
        ):
            raise DynamicRunError(
                "clean_baseline_invalid",
                "The restored sandbox baseline is not account-free and clean.",
            )
        progress(20, "preparing", "Starting runtime collectors.")
        _adb(tools.adb, serial, ["logcat", "-c"], runner, 10)
        with logcat_path.open("w", encoding="utf-8") as log:
            logcat_process = subprocess.Popen(
                [str(tools.adb), "-s", serial, "logcat", "-v", "threadtime"],
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
        collectors["logcat"] = ("running", "Logcat capture started before launch.")
        collectors["network_pcap"] = (
            "running",
            "Emulator packet capture started before launch.",
        )
        before_path = output / "filesystem-before.txt"
        _write_command_text(
            before_path,
            [
                str(tools.adb),
                "-s",
                serial,
                "shell",
                "find",
                "/sdcard/Android/data",
                "-maxdepth",
                "4",
                "-type",
                "f",
            ],
            20,
            runner,
        )
        collectors["filesystem_diff"] = (
            "running",
            "Accessible shared storage baseline captured.",
        )
        check_stop()
        progress(32, "running", "Installing preserved APK evidence.")
        install = _adb(
            tools.adb,
            serial,
            ["install", "--no-streaming", "-r", str(context.apk_path)],
            runner,
            60,
        )
        if install.returncode != 0 or "success" not in install.output.casefold():
            raise DynamicRunError(
                "install_failed",
                "The APK could not be installed in the clean sandbox.",
            )
        events.append(
            {
                "event_type": "package_installed",
                "category": "lifecycle",
                "source": "adb",
                "confidence": "high",
                "detail": {"package_name": context.package_name},
            }
        )
        progress(42, "running", "Launching the app with bounded interaction.")
        if context.launcher_activity:
            component = (
                context.launcher_activity
                if "/" in context.launcher_activity
                else f"{context.package_name}/{context.launcher_activity}"
            )
            launch = _adb(
                tools.adb,
                serial,
                ["shell", "am", "start", "-W", "-n", component],
                runner,
                30,
            )
        else:
            launch = _adb(
                tools.adb,
                serial,
                [
                    "shell",
                    "monkey",
                    "-p",
                    context.package_name,
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "1",
                ],
                runner,
                30,
            )
        if launch.returncode != 0:
            partial_reasons.append("No launcher activity could be started.")
        else:
            events.append(
                {
                    "event_type": "application_launched",
                    "category": "lifecycle",
                    "source": "adb",
                    "confidence": "high",
                    "detail": {"output": launch.output[:2000]},
                }
            )
        remote_video = "/sdcard/apk-evidence-baseline.mp4"
        screen_record_process = subprocess.Popen(
            [
                str(tools.adb),
                "-s",
                serial,
                "shell",
                "screenrecord",
                "--time-limit",
                str(context.screen_record_seconds),
                remote_video,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            ),
        )
        collectors["screen_recording"] = (
            "running",
            "Bounded Android screen recording started.",
        )
        observation_end = min(deadline, time.monotonic() + 15)
        while time.monotonic() < observation_end:
            check_stop()
            time.sleep(1)
        progress(65, "collecting", "Collecting observable runtime state.")
        command_artifacts = [
            (
                "processes.txt",
                ["shell", "ps", "-A"],
                "processes_services",
            ),
            (
                "services.txt",
                ["shell", "dumpsys", "activity", "services", context.package_name],
                "processes_services",
            ),
            (
                "appops.txt",
                ["shell", "cmd", "appops", "get", context.package_name],
                "permissions_appops",
            ),
            (
                "window.xml",
                ["shell", "uiautomator", "dump", "/dev/tty"],
                "permissions_appops",
            ),
        ]
        for filename, arguments, collector in command_artifacts:
            ok = _write_command_text(
                output / filename,
                [str(tools.adb), "-s", serial, *arguments],
                20,
                runner,
            )
            if not ok:
                partial_reasons.append(f"{filename} collection was incomplete.")
            collectors[collector] = (
                "completed" if ok else "partial",
                f"{filename} {'captured' if ok else 'was unavailable'}.",
            )
        pid = _adb(
            tools.adb,
            serial,
            ["shell", "pidof", context.package_name],
            runner,
            10,
        )
        maps_path = output / "loaded-code.txt"
        maps_ok = False
        if pid.returncode == 0 and pid.output.split():
            maps_ok = _write_command_text(
                maps_path,
                [
                    str(tools.adb),
                    "-s",
                    serial,
                    "shell",
                    "cat",
                    f"/proc/{pid.output.split()[0]}/maps",
                ],
                20,
                runner,
            )
        collectors["loaded_code"] = (
            "completed" if maps_ok else "partial",
            (
                "Loaded DEX and native mappings captured."
                if maps_ok
                else "Process mappings were not readable from the shell."
            ),
        )
        if not maps_ok:
            partial_reasons.append("Loaded code mappings were not observable.")
        screenshot_path = output / "startup.png"
        screenshot_ok = _capture_binary(
            [str(tools.adb), "-s", serial, "exec-out", "screencap", "-p"],
            screenshot_path,
            20,
        )
        collectors["screenshots"] = (
            "completed" if screenshot_ok else "partial",
            "Startup screenshot captured." if screenshot_ok else "Screenshot capture failed.",
        )
        if not screenshot_ok:
            partial_reasons.append("Screenshot capture failed.")
        if screen_record_process.poll() is None:
            screen_record_process.terminate()
            try:
                screen_record_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                screen_record_process.kill()
        video_path = output / "baseline.mp4"
        pull_video = _adb(
            tools.adb,
            serial,
            ["pull", remote_video, str(video_path)],
            runner,
            30,
        )
        video_ok = pull_video.returncode == 0 and video_path.is_file()
        collectors["screen_recording"] = (
            "completed" if video_ok else "partial",
            "Bounded screen recording captured." if video_ok else "Screen recording was unavailable.",
        )
        if not video_ok:
            partial_reasons.append("Screen recording was unavailable.")
        after_path = output / "filesystem-after.txt"
        after_ok = _write_command_text(
            after_path,
            [
                str(tools.adb),
                "-s",
                serial,
                "shell",
                "find",
                "/sdcard/Android/data",
                "-maxdepth",
                "4",
                "-type",
                "f",
            ],
            20,
            runner,
        )
        before_lines = set(before_path.read_text(encoding="utf-8").splitlines())
        after_lines = set(after_path.read_text(encoding="utf-8").splitlines())
        diff_path = output / "filesystem-diff.json"
        diff_path.write_text(
            json.dumps(
                {
                    "created": sorted(after_lines - before_lines),
                    "removed": sorted(before_lines - after_lines),
                    "scope": "ADB-readable shared storage only",
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        collectors["filesystem_diff"] = (
            "completed" if after_ok else "partial",
            "Before/after shared storage state compared.",
        )
        if logcat_process.poll() is None:
            logcat_process.terminate()
            try:
                logcat_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logcat_process.kill()
        collectors["logcat"] = ("completed", "Bounded logcat capture completed.")
        collectors["network_pcap"] = (
            "completed" if pcap_path.is_file() else "partial",
            (
                "Packet capture preserved; proxy-visible content was not available."
                if pcap_path.is_file()
                else "Packet capture was unavailable."
            ),
        )
        events.extend(_parse_logcat(logcat_path, context.package_name))
        events.extend(_parse_appops(output / "appops.txt"))
        events.extend(_pcap_network_events(pcap_path))
        progress(88, "collecting", "Hashing preserved runtime artifacts.")
    except DynamicRunCancelled:
        termination_status = "cancelled"
        partial_reasons.append("The run was cancelled before every collector completed.")
    except DynamicRunTimedOut:
        termination_status = "timed_out"
        partial_reasons.append("The run reached its configured time limit.")
    except DynamicRunError as error:
        failure = error
        partial_reasons.append(str(error))
    except Exception:
        failure = DynamicRunError(
            "unexpected_error",
            "Dynamic execution failed unexpectedly.",
        )
        partial_reasons.append(str(failure))
    finally:
        if logcat_process and logcat_process.poll() is None:
            logcat_process.terminate()
        if screen_record_process and screen_record_process.poll() is None:
            screen_record_process.terminate()
        if tools.adb:
            _adb(
                tools.adb,
                serial,
                ["shell", "am", "force-stop", context.package_name],
                runner,
                10,
            )
            _adb(
                tools.adb,
                serial,
                ["uninstall", context.package_name],
                runner,
                30,
            )
            restore = _adb(
                tools.adb,
                serial,
                [
                    "emu",
                    "avd",
                    "snapshot",
                    "load",
                    context.profile["clean_snapshot_name"],
                ],
                runner,
                60,
            )
            package_check = None
            restore_deadline = time.monotonic() + 60
            while time.monotonic() < restore_deadline:
                boot = _adb(
                    tools.adb,
                    serial,
                    ["shell", "getprop", "sys.boot_completed"],
                    runner,
                    10,
                )
                if boot.returncode == 0 and boot.output.strip() == "1":
                    package_check = _adb(
                        tools.adb,
                        serial,
                        ["shell", "pm", "path", context.package_name],
                        runner,
                        15,
                    )
                    break
                time.sleep(1)
            cleanup_status = (
                "restored"
                if restore.returncode == 0
                and "OK" in restore.output.upper()
                and package_check is not None
                and package_check.returncode != 0
                else "failed"
            )
            _adb(tools.adb, serial, ["emu", "kill"], runner, 10)
        if emulator_process and emulator_process.poll() is None:
            try:
                emulator_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                emulator_process.terminate()
    artifacts = []
    total_size = 0
    mime_types = {
        ".png": "image/png",
        ".mp4": "video/mp4",
        ".pcap": "application/vnd.tcpdump.pcap",
        ".json": "application/json",
        ".xml": "application/xml",
    }
    for path in sorted(output.iterdir()):
        if not path.is_file() or path.stat().st_size == 0:
            continue
        total_size += path.stat().st_size
        if total_size > context.artifact_limit_bytes:
            path.unlink(missing_ok=True)
            partial_reasons.append("The artifact storage limit was reached.")
            continue
        artifacts.append(
            CollectedArtifact(
                artifact_type=path.stem.replace("-", "_"),
                path=path,
                mime_type=mime_types.get(path.suffix.casefold(), "text/plain"),
            )
        )
    summary = {
        "event_count": len(events),
        "artifact_count": len(artifacts),
        "artifact_bytes": sum(item.path.stat().st_size for item in artifacts),
        "partial_reasons": sorted(set(partial_reasons)),
        "network_visibility": (
            "Packet metadata captured. TLS content and certificate-pinned "
            "traffic were not decrypted."
        ),
        "interaction_policy": "Launch and 15-second passive observation only.",
    }
    if termination_status or failure:
        collectors = {
            name: (
                ("partial", "Run ended before this collector completed.")
                if status in {"pending", "running"}
                else (status, detail)
            )
            for name, (status, detail) in collectors.items()
        }
    status: Literal[
        "completed",
        "partial",
        "failed",
        "cancelled",
        "timed_out",
    ] = (
        "failed"
        if failure
        else termination_status
        if termination_status
        else ("partial" if partial_reasons else "completed")
    )
    return ExecutionResult(
        status=status,
        cleanup_status=cleanup_status,
        summary=summary,
        collectors=collectors,
        events=events,
        artifacts=artifacts,
        error_code=failure.code if failure else None,
        error_message=str(failure) if failure else None,
    )


class DynamicRunManager:
    def __init__(
        self,
        settings: Settings,
        executor: DynamicExecutor | None = None,
        readiness_checker: Callable[[Settings], dict] | None = None,
    ) -> None:
        self.settings = settings
        self.executor = executor or _default_execute
        self.readiness_checker = readiness_checker or scan_sandbox
        self.pool = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="dynamic-run",
        )
        self.lock = threading.Lock()
        self.cancel_events: dict[str, threading.Event] = {}

    def create(self, sample_id: str) -> dict:
        sample = _sample(self.settings.database_path, sample_id)
        package_name, launcher_activity = _identity_from_sample(sample)
        readiness = self.readiness_checker(self.settings)
        if not readiness["installation_enabled"]:
            raise DynamicRunError(
                "sandbox_not_ready",
                "Dynamic execution is blocked until every sandbox safety check passes.",
            )
        profile = _selected_profile(self.settings.database_path)
        if (
            not profile
            or not profile["clean_snapshot_name"]
            or not profile["clean_snapshot_verified_at"]
        ):
            raise DynamicRunError(
                "clean_snapshot_missing",
                "The approved sandbox has no verified clean snapshot.",
            )
        with connect(self.settings.database_path) as connection:
            active = connection.execute(
                """
                SELECT * FROM dynamic_runs
                WHERE sample_id = ?
                  AND status IN ('queued', 'preparing', 'running', 'collecting')
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (sample_id,),
            ).fetchone()
            if active:
                return _run_response(connection, active)
            run_id = str(uuid.uuid4())
            output = _safe_output_directory(self.settings, sample, run_id)
            environment = {
                "sandbox_profile": profile["avd_name"],
                "system_image": profile["system_image"],
                "android_api": profile["android_api"],
                "clean_snapshot": profile["clean_snapshot_name"],
                "readiness_checked_at": readiness["last_checked_at"],
                "output_directory": str(output),
            }
            timestamp = _now()
            connection.execute(
                """
                INSERT INTO dynamic_runs (
                    id, sample_id, sandbox_profile_id, status, progress,
                    message, package_name, launcher_activity,
                    run_timeout_seconds, artifact_limit_bytes,
                    environment_json, created_at
                )
                VALUES (?, ?, ?, 'queued', 0, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    sample_id,
                    profile["id"],
                    "Queued for isolated execution.",
                    package_name,
                    launcher_activity,
                    self.settings.dynamic_run_timeout_seconds,
                    self.settings.dynamic_max_artifact_bytes,
                    json.dumps(environment, sort_keys=True),
                    timestamp,
                ),
            )
            connection.executemany(
                """
                INSERT INTO dynamic_collectors (
                    id, run_id, collector_name, status, detail
                )
                VALUES (?, ?, ?, 'pending', 'Collector is pending.')
                """,
                [
                    (str(uuid.uuid4()), run_id, name)
                    for name in COLLECTOR_NAMES
                ],
            )
            connection.execute(
                "UPDATE samples SET dynamic_status = 'queued' WHERE id = ?",
                (sample_id,),
            )
            row = connection.execute(
                "SELECT * FROM dynamic_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            response = _run_response(connection, row)
        with self.lock:
            self.cancel_events[run_id] = threading.Event()
        self.pool.submit(self._run, run_id)
        record_event(
            self.settings.database_path,
            "dynamic_run_queued",
            f"run_id={run_id};sample_id={sample_id}",
        )
        return response

    def cancel(self, run_id: str) -> dict:
        with self.lock:
            cancel_event = self.cancel_events.get(run_id)
        if cancel_event is None:
            current = get_dynamic_run(self.settings.database_path, run_id)
            if current["status"] not in TERMINAL_STATUSES:
                raise DynamicRunNotFoundError(run_id)
            return current
        cancel_event.set()
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE dynamic_runs
                SET message = 'Cancellation requested.'
                WHERE id = ? AND status NOT IN (
                    'completed', 'partial', 'failed', 'cancelled', 'timed_out'
                )
                """,
                (run_id,),
            )
        return get_dynamic_run(self.settings.database_path, run_id)

    def _progress(
        self,
        run_id: str,
        progress: int,
        status: str,
        message: str,
    ) -> None:
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE dynamic_runs
                SET progress = ?, status = ?, message = ?,
                    started_at = COALESCE(started_at, ?)
                WHERE id = ?
                """,
                (progress, status, message, _now(), run_id),
            )
            connection.execute(
                """
                UPDATE samples
                SET dynamic_status = 'running'
                WHERE id = (
                    SELECT sample_id FROM dynamic_runs WHERE id = ?
                )
                """,
                (run_id,),
            )

    def _context(self, run_id: str) -> DynamicContext:
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                """
                SELECT r.*, s.evidence_path
                FROM dynamic_runs r
                JOIN samples s ON s.id = r.sample_id
                WHERE r.id = ?
                """,
                (run_id,),
            ).fetchone()
            profile = connection.execute(
                "SELECT * FROM sandbox_profiles WHERE id = ?",
                (row["sandbox_profile_id"],),
            ).fetchone()
        environment = json.loads(row["environment_json"])
        return DynamicContext(
            run_id=run_id,
            sample_id=row["sample_id"],
            apk_path=Path(row["evidence_path"]),
            output_directory=Path(environment["output_directory"]),
            package_name=row["package_name"],
            launcher_activity=row["launcher_activity"],
            profile=dict(profile),
            timeout_seconds=row["run_timeout_seconds"],
            artifact_limit_bytes=row["artifact_limit_bytes"],
            screen_record_seconds=self.settings.dynamic_screen_record_seconds,
        )

    def _persist_result(self, run_id: str, result: ExecutionResult) -> None:
        timestamp = _now()
        final_status = result.status if result.cleanup_status == "restored" else "failed"
        cleanup_failed = result.cleanup_status != "restored"
        error_code = (
            "sandbox_restore_failed" if cleanup_failed else result.error_code
        )
        error_message = (
            "The clean sandbox state could not be restored."
            if cleanup_failed
            else result.error_message
        )
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE dynamic_runs
                SET status = ?, progress = 100, message = ?,
                    cleanup_status = ?, summary_json = ?, completed_at = ?,
                    error_code = ?, error_message = ?
                WHERE id = ?
                """,
                (
                    final_status,
                    (
                        "Dynamic evidence collection completed."
                        if final_status in {"completed", "partial"}
                        else "Dynamic run stopped and collected evidence was preserved."
                        if final_status in {"cancelled", "timed_out"}
                        else "Dynamic execution failed; collected evidence was preserved."
                        if not cleanup_failed
                        else "Dynamic evidence was preserved, but cleanup failed."
                    ),
                    result.cleanup_status,
                    json.dumps(result.summary, sort_keys=True),
                    timestamp,
                    error_code,
                    error_message,
                    run_id,
                ),
            )
            connection.executemany(
                """
                UPDATE dynamic_collectors
                SET status = ?, detail = ?,
                    started_at = COALESCE(started_at, ?), completed_at = ?
                WHERE run_id = ? AND collector_name = ?
                """,
                [
                    (status, detail, timestamp, timestamp, run_id, name)
                    for name, (status, detail) in result.collectors.items()
                ],
            )
            connection.executemany(
                """
                INSERT INTO dynamic_events (
                    id, run_id, event_type, category, source, confidence,
                    detail_json, observed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(uuid.uuid4()),
                        run_id,
                        event["event_type"],
                        event["category"],
                        event["source"],
                        event["confidence"],
                        json.dumps(event["detail"], sort_keys=True),
                        timestamp,
                    )
                    for event in result.events
                ],
            )
            connection.executemany(
                """
                INSERT INTO dynamic_artifacts (
                    id, run_id, artifact_type, filename, evidence_path,
                    mime_type, sha256, file_size, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(uuid.uuid4()),
                        run_id,
                        artifact.artifact_type,
                        artifact.path.name,
                        str(artifact.path),
                        artifact.mime_type,
                        _sha256(artifact.path),
                        artifact.path.stat().st_size,
                        timestamp,
                    )
                    for artifact in result.artifacts
                ],
            )
            connection.execute(
                """
                UPDATE samples
                SET dynamic_status = ?,
                    report_status = CASE
                        WHEN report_status = 'available' THEN 'outdated'
                        ELSE report_status
                    END
                WHERE id = (
                    SELECT sample_id FROM dynamic_runs WHERE id = ?
                )
                """,
                (
                    (
                        "completed"
                        if final_status == "completed"
                        else "partial"
                        if final_status == "partial"
                        else "failed"
                        if final_status in {"failed", "timed_out"}
                        else "not_started"
                    ),
                    run_id,
                ),
            )
        record_event(
            self.settings.database_path,
            "dynamic_run_completed",
            f"run_id={run_id};status={final_status};cleanup={result.cleanup_status}",
        )

    def _fail(
        self,
        run_id: str,
        status: str,
        code: str,
        message: str,
    ) -> None:
        timestamp = _now()
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE dynamic_runs
                SET status = ?, progress = 100, message = ?,
                    error_code = ?, error_message = ?,
                    cleanup_status = CASE
                        WHEN cleanup_status = 'pending' THEN 'failed'
                        ELSE cleanup_status
                    END,
                    completed_at = ?
                WHERE id = ?
                """,
                (status, message, code, message, timestamp, run_id),
            )
            connection.execute(
                """
                UPDATE samples
                SET dynamic_status = ?,
                    report_status = CASE
                        WHEN report_status = 'available' THEN 'outdated'
                        ELSE report_status
                    END
                WHERE id = (
                    SELECT sample_id FROM dynamic_runs WHERE id = ?
                )
                """,
                (
                    "failed" if status in {"failed", "timed_out"} else "not_started",
                    run_id,
                ),
            )
        record_event(
            self.settings.database_path,
            "dynamic_run_failed",
            f"run_id={run_id};status={status};code={code}",
        )

    def _run(self, run_id: str) -> None:
        with self.lock:
            cancel_event = self.cancel_events[run_id]
        try:
            context = self._context(run_id)
            result = self.executor(
                context,
                cancel_event.is_set,
                lambda value, status, message: self._progress(
                    run_id,
                    value,
                    status,
                    message,
                ),
            )
            self._persist_result(run_id, result)
        except DynamicRunCancelled:
            self._fail(
                run_id,
                "cancelled",
                "cancelled",
                "Dynamic run was cancelled and cleanup was requested.",
            )
        except DynamicRunTimedOut:
            self._fail(
                run_id,
                "timed_out",
                "timed_out",
                "Dynamic run reached its configured time limit.",
            )
        except DynamicRunError as error:
            self._fail(run_id, "failed", error.code, str(error))
        except Exception as error:
            self._fail(
                run_id,
                "failed",
                "unexpected_error",
                "Dynamic execution failed unexpectedly.",
            )
            record_event(
                self.settings.database_path,
                "dynamic_run_internal_error",
                f"run_id={run_id};error={type(error).__name__}",
            )
        finally:
            with self.lock:
                self.cancel_events.pop(run_id, None)

    def shutdown(self) -> None:
        with self.lock:
            for event in self.cancel_events.values():
                event.set()
        self.pool.shutdown(wait=True, cancel_futures=True)
