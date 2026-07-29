from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import sqlite3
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
from .dynamic import (
    CollectedArtifact,
    DynamicRunError,
    DynamicSampleNotFoundError,
    _capture_binary,
    _identity_from_sample,
    _parse_appops,
    _parse_logcat,
    _pcap_network_events,
    _sample,
    _write_command_text,
)
from .sandbox import (
    CommandRunner,
    _adb,
    _available_emulator_port,
    _run_command,
    _selected_profile,
    discover_tools,
    sandbox_workspace,
    scan_sandbox,
)

ACTIVE_STATUSES = {"waiting", "starting", "active", "paused", "stopping"}
TERMINAL_STATUSES = {
    "stopped",
    "timed_out",
    "emergency_stopped",
    "partial",
    "failed",
}
INTERACTION_ACTIONS = {
    "tap",
    "swipe",
    "back",
    "home",
    "synthetic_text",
    "bookmark",
}
SYNTHETIC_KEYS = {
    "test_name",
    "test_email",
    "test_phone",
    "test_password",
    "test_message",
}


class GuidedSessionError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class GuidedSessionNotFoundError(LookupError):
    pass


class GuidedArtifactNotFoundError(LookupError):
    pass


class GuidedArtifactIntegrityError(RuntimeError):
    pass


@dataclass(frozen=True)
class GuidedContext:
    session_id: str
    sample_id: str
    apk_path: Path
    output_directory: Path
    package_name: str
    launcher_activity: str | None
    profile: dict[str, Any]
    synthetic_profile: dict[str, Any]
    timeout_seconds: int
    artifact_limit_bytes: int
    frame_interval_seconds: float
    provision_action_id: str


@dataclass(frozen=True)
class GuidedActionCommand:
    id: str
    action_type: str
    detail: dict[str, Any]
    synthetic_value_key: str | None


@dataclass
class GuidedControl:
    actions: queue.Queue[GuidedActionCommand]
    stop_event: threading.Event
    emergency_event: threading.Event
    paused_event: threading.Event


@dataclass(frozen=True)
class GuidedResult:
    status: Literal[
        "stopped",
        "timed_out",
        "emergency_stopped",
        "partial",
        "failed",
    ]
    cleanup_status: Literal["restored", "failed"]
    summary: dict[str, Any]
    events: list[dict[str, Any]]
    artifacts: list[CollectedArtifact]
    error_code: str | None = None
    error_message: str | None = None


ProgressCallback = Callable[[int, str, str], None]
ActionCallback = Callable[
    [GuidedActionCommand, str, str, Path | None],
    None,
]


class GuidedExecutor(Protocol):
    def __call__(
        self,
        context: GuidedContext,
        control: GuidedControl,
        progress: ProgressCallback,
        action_result: ActionCallback,
    ) -> GuidedResult: ...


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _synthetic_profile(session_id: str) -> dict[str, Any]:
    suffix = int(hashlib.sha256(session_id.encode()).hexdigest()[:6], 16)
    phone_suffix = f"{suffix % 10_000:04d}"
    return {
        "label": "Synthetic test data only",
        "values": {
            "test_name": "Synthetic Test User",
            "test_email": f"officer-test-{phone_suffix}@example.invalid",
            "test_phone": f"+155501{phone_suffix}",
            "test_password": f"SyntheticOnly{phone_suffix}",
            "test_message": "Synthetic investigation test message",
        },
        "contact": {
            "name": "Synthetic Contact",
            "phone": f"+155502{phone_suffix}",
        },
        "message": {
            "from": f"+155502{phone_suffix}",
            "body": "Synthetic message for isolated APK testing",
        },
        "file": {
            "name": "SYNTHETIC_TEST_FILE.txt",
            "content": "Synthetic test file. No real-person or case data.",
        },
        "location": {
            "label": "Synthetic test location",
            "latitude": 28.6139,
            "longitude": 77.2090,
        },
    }


def _safe_output_directory(
    settings: Settings,
    sample: sqlite3.Row,
    session_id: str,
) -> Path:
    evidence_root = settings.evidence_directory.resolve()
    apk_path = Path(sample["evidence_path"] or "").resolve()
    case_directory = Path(sample["case_evidence_path"] or "").resolve()
    if not apk_path.is_file() or not apk_path.is_relative_to(evidence_root):
        raise GuidedSessionError(
            "evidence_missing",
            "The preserved APK evidence file is unavailable.",
        )
    if (
        not case_directory.is_dir()
        or not case_directory.is_relative_to(evidence_root)
    ):
        raise GuidedSessionError(
            "evidence_path_invalid",
            "The case evidence directory is unavailable.",
        )
    output = (case_directory / "guided" / session_id).resolve()
    if not output.is_relative_to(case_directory):
        raise GuidedSessionError(
            "output_path_invalid",
            "The guided evidence path is outside the case directory.",
        )
    output.mkdir(parents=True, exist_ok=False)
    return output


def _artifact_response(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "artifact_type": row["artifact_type"],
        "filename": row["filename"],
        "local_path": row["evidence_path"],
        "mime_type": row["mime_type"],
        "sha256": row["sha256"],
        "file_size": row["file_size"],
        "claim_label": row["claim_label"],
        "created_at": row["created_at"],
    }


def _session_response(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
) -> dict[str, Any]:
    actions = [
        {
            "id": action["id"],
            "action_type": action["action_type"],
            "detail": json.loads(action["detail_json"]),
            "synthetic_value_key": action["synthetic_value_key"],
            "result_status": action["result_status"],
            "result_detail": action["result_detail"],
            "occurred_at": action["occurred_at"],
            "completed_at": action["completed_at"],
        }
        for action in connection.execute(
            """
            SELECT * FROM guided_actions
            WHERE session_id = ?
            ORDER BY occurred_at, id
            """,
            (row["id"],),
        ).fetchall()
    ]
    events = [
        {
            "id": event["id"],
            "event_type": event["event_type"],
            "category": event["category"],
            "source": event["source"],
            "confidence": event["confidence"],
            "claim_label": event["claim_label"],
            "detail": json.loads(event["detail_json"]),
            "observed_at": event["observed_at"],
        }
        for event in connection.execute(
            """
            SELECT * FROM guided_events
            WHERE session_id = ?
            ORDER BY observed_at, id
            """,
            (row["id"],),
        ).fetchall()
    ]
    artifacts = [
        _artifact_response(artifact)
        for artifact in connection.execute(
            """
            SELECT * FROM guided_artifacts
            WHERE session_id = ?
            ORDER BY created_at, id
            """,
            (row["id"],),
        ).fetchall()
    ]
    bookmarks = [
        {
            "id": bookmark["id"],
            "action_id": bookmark["action_id"],
            "artifact_id": bookmark["artifact_id"],
            "title": bookmark["title"],
            "note": bookmark["note"],
            "created_at": bookmark["created_at"],
        }
        for bookmark in connection.execute(
            """
            SELECT * FROM guided_bookmarks
            WHERE session_id = ?
            ORDER BY created_at, id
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
        "package_name": row["package_name"],
        "launcher_activity": row["launcher_activity"],
        "session_timeout_seconds": row["session_timeout_seconds"],
        "synthetic_profile": json.loads(row["synthetic_profile_json"]),
        "consented_at": row["consented_at"],
        "cleanup_status": row["cleanup_status"],
        "error_code": row["error_code"],
        "error_message": row["error_message"],
        "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
        "frame_available": bool(
            row["latest_frame_path"]
            and Path(row["latest_frame_path"]).is_file()
        ),
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "actions": actions,
        "events": events,
        "artifacts": artifacts,
        "bookmarks": bookmarks,
    }


def get_guided_session(database_path: Path, session_id: str) -> dict[str, Any]:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM guided_sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            raise GuidedSessionNotFoundError(session_id)
        return _session_response(connection, row)


def list_guided_workspace(settings: Settings) -> dict[str, Any]:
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
        all_sessions = []
        for row in rows:
            session_rows = connection.execute(
                """
                SELECT * FROM guided_sessions
                WHERE sample_id = ?
                ORDER BY created_at DESC
                """,
                (row["sample_id"],),
            ).fetchall()
            sessions = [
                _session_response(connection, session)
                for session in session_rows
            ]
            all_sessions.extend(sessions)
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
                    "sessions": sessions,
                }
            )
    return {
        "sandbox_state": sandbox["state"],
        "installation_enabled": sandbox["installation_enabled"],
        "samples": samples,
        "summary": {
            "sample_count": len(samples),
            "session_count": len(all_sessions),
            "active_count": sum(
                session["status"] in ACTIVE_STATUSES
                for session in all_sessions
            ),
            "action_count": sum(
                len(session["actions"]) for session in all_sessions
            ),
            "bookmark_count": sum(
                len(session["bookmarks"]) for session in all_sessions
            ),
        },
    }


def guided_artifact(
    database_path: Path,
    artifact_id: str,
) -> tuple[Path, str, str]:
    with connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT a.*, s.output_directory
            FROM guided_artifacts a
            JOIN guided_sessions s ON s.id = a.session_id
            WHERE a.id = ?
            """,
            (artifact_id,),
        ).fetchone()
    if row is None:
        raise GuidedArtifactNotFoundError(artifact_id)
    path = Path(row["evidence_path"]).resolve()
    output = Path(row["output_directory"]).resolve()
    if not path.is_file() or not path.is_relative_to(output):
        raise GuidedArtifactNotFoundError(artifact_id)
    if path.stat().st_size != row["file_size"] or _sha256(path) != row["sha256"]:
        raise GuidedArtifactIntegrityError(
            "The guided artifact no longer matches its preserved hash."
        )
    return path, row["mime_type"], row["filename"]


def guided_frame(database_path: Path, session_id: str) -> Path:
    with connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT latest_frame_path, output_directory
            FROM guided_sessions
            WHERE id = ?
            """,
            (session_id,),
        ).fetchone()
    if row is None:
        raise GuidedSessionNotFoundError(session_id)
    if not row["latest_frame_path"]:
        raise GuidedArtifactNotFoundError(session_id)
    path = Path(row["latest_frame_path"]).resolve()
    output = Path(row["output_directory"]).resolve()
    if not path.is_file() or not path.is_relative_to(output):
        raise GuidedArtifactNotFoundError(session_id)
    return path


def _screen_size(
    adb: Path,
    serial: str,
    runner: CommandRunner,
) -> tuple[int, int]:
    result = _adb(adb, serial, ["shell", "wm", "size"], runner, 10)
    match = re.search(r"(\d+)x(\d+)", result.output)
    if result.returncode != 0 or not match:
        return 1080, 1920
    return int(match.group(1)), int(match.group(2))


def _default_guided_execute(
    context: GuidedContext,
    control: GuidedControl,
    progress: ProgressCallback,
    action_result: ActionCallback,
) -> GuidedResult:
    tools = discover_tools()
    if not tools.adb or not tools.emulator:
        return GuidedResult(
            status="failed",
            cleanup_status="failed",
            summary={"partial_reasons": ["ADB or Android Emulator is unavailable."]},
            events=[],
            artifacts=[],
            error_code="android_tools_missing",
            error_message="ADB or Android Emulator is unavailable.",
        )
    runner = _run_command
    port = _available_emulator_port()
    serial = f"emulator-{port}"
    deadline = time.monotonic() + context.timeout_seconds
    output = context.output_directory
    emulator_log = output / "emulator.log"
    pcap_path = output / "network.pcap"
    logcat_path = output / "logcat.txt"
    latest_path = output / "latest-frame.png"
    emulator_process: subprocess.Popen[str] | None = None
    logcat_process: subprocess.Popen[str] | None = None
    video_process: subprocess.Popen[bytes] | None = None
    cleanup_status: Literal["restored", "failed"] = "failed"
    end_status: Literal[
        "stopped", "timed_out", "emergency_stopped", "partial", "failed"
    ] = "stopped"
    error_code: str | None = None
    error_message: str | None = None
    partial_reasons: list[str] = []
    events: list[dict[str, Any]] = []
    last_frame_at = 0.0

    def capture_frame(path: Path, *, update_live_frame: bool = True) -> bool:
        temporary = path.with_suffix(".tmp.png")
        ok = _capture_binary(
            [str(tools.adb), "-s", serial, "exec-out", "screencap", "-p"],
            temporary,
            15,
        )
        if ok:
            os.replace(temporary, path)
            if update_live_frame:
                with connect(context_database) as connection:
                    connection.execute(
                        """
                        UPDATE guided_sessions
                        SET latest_frame_path = ?
                        WHERE id = ?
                        """,
                        (str(path), context.session_id),
                    )
        temporary.unlink(missing_ok=True)
        return ok

    context_database = Path(context.profile["_database_path"])
    try:
        progress(5, "starting", "Starting the clean Android sandbox.")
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
            if control.stop_event.is_set():
                end_status = (
                    "emergency_stopped"
                    if control.emergency_event.is_set()
                    else "stopped"
                )
                break
            if time.monotonic() >= deadline:
                end_status = "timed_out"
                break
            if emulator_process.poll() is not None:
                raise GuidedSessionError(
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
            time.sleep(1)
        if end_status in {"stopped", "emergency_stopped", "timed_out"} and (
            control.stop_event.is_set() or time.monotonic() >= deadline
        ):
            partial_reasons.append("Session ended before app launch.")
        else:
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
                raise GuidedSessionError(
                    "clean_baseline_invalid",
                    "The restored sandbox baseline is not account-free and clean.",
                )
            progress(18, "starting", "Starting evidence collectors.")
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
            _write_command_text(
                output / "filesystem-before.txt",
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
            install = _adb(
                tools.adb,
                serial,
                ["install", "--no-streaming", "-r", str(context.apk_path)],
                runner,
                60,
            )
            if install.returncode != 0 or "success" not in install.output.casefold():
                raise GuidedSessionError(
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
            progress(30, "starting", "Provisioning labelled synthetic test data.")
            synthetic = context.synthetic_profile
            provision_results = [
                _adb(
                    tools.adb,
                    serial,
                    [
                        "emu",
                        "geo",
                        "fix",
                        str(synthetic["location"]["longitude"]),
                        str(synthetic["location"]["latitude"]),
                    ],
                    runner,
                    15,
                ),
                _adb(
                    tools.adb,
                    serial,
                    [
                        "shell",
                        "content",
                        "insert",
                        "--uri",
                        "content://sms/inbox",
                        "--bind",
                        f"address:s:{synthetic['message']['from']}",
                        "--bind",
                        f"body:s:{synthetic['message']['body']}",
                        "--bind",
                        "read:i:1",
                    ],
                    runner,
                    15,
                ),
                _adb(
                    tools.adb,
                    serial,
                    [
                        "shell",
                        "sh",
                        "-c",
                        (
                            "mkdir -p /sdcard/Download && "
                            "printf 'Synthetic test file. No real-person or case data.' "
                            "> /sdcard/Download/SYNTHETIC_TEST_FILE.txt"
                        ),
                    ],
                    runner,
                    15,
                ),
            ]
            contact_container = _adb(
                tools.adb,
                serial,
                [
                    "shell",
                    "content",
                    "insert",
                    "--uri",
                    "content://contacts/raw_contacts",
                    "--bind",
                    "account_type:s:",
                    "--bind",
                    "account_name:s:",
                ],
                runner,
                15,
            )
            provision_results.append(contact_container)
            contact_id_match = re.search(r"/(\d+)\s*$", contact_container.output)
            if contact_container.returncode == 0 and contact_id_match:
                raw_contact_id = contact_id_match.group(1)
                for mimetype, value in (
                    (
                        "vnd.android.cursor.item/name",
                        synthetic["contact"]["name"],
                    ),
                    (
                        "vnd.android.cursor.item/phone_v2",
                        synthetic["contact"]["phone"],
                    ),
                ):
                    provision_results.append(
                        _adb(
                            tools.adb,
                            serial,
                            [
                                "shell",
                                "content",
                                "insert",
                                "--uri",
                                "content://com.android.contacts/data",
                                "--bind",
                                f"raw_contact_id:i:{raw_contact_id}",
                                "--bind",
                                f"mimetype:s:{mimetype}",
                                "--bind",
                                f"data1:s:{value}",
                            ],
                            runner,
                            15,
                        )
                    )
            else:
                partial_reasons.append(
                    "The synthetic contact provider did not return a contact identifier."
                )
            provision_ok = (
                contact_id_match is not None
                and all(item.returncode == 0 for item in provision_results)
            )
            if not provision_ok:
                partial_reasons.append(
                    "Some synthetic records could not be provisioned on this Android image."
                )
            action_result(
                GuidedActionCommand(
                    context.provision_action_id,
                    "synthetic_provision",
                    {"profile_label": synthetic["label"]},
                    None,
                ),
                "completed" if provision_ok else "failed",
                (
                    "Synthetic location, SMS, contact, and test file provisioned."
                    if provision_ok
                    else "Synthetic provisioning completed with unavailable providers."
                ),
                None,
            )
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
            remote_video = "/sdcard/apk-evidence-guided.mp4"
            video_process = subprocess.Popen(
                [
                    str(tools.adb),
                    "-s",
                    serial,
                    "shell",
                    "screenrecord",
                    "--time-limit",
                    str(min(context.timeout_seconds, 180)),
                    remote_video,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
            width, height = _screen_size(tools.adb, serial, runner)
            capture_frame(latest_path)
            progress(45, "active", "Guided interaction is active.")
            while True:
                if control.stop_event.is_set():
                    end_status = (
                        "emergency_stopped"
                        if control.emergency_event.is_set()
                        else "stopped"
                    )
                    break
                if time.monotonic() >= deadline:
                    end_status = "timed_out"
                    break
                now = time.monotonic()
                if now - last_frame_at >= context.frame_interval_seconds:
                    capture_frame(latest_path)
                    last_frame_at = now
                try:
                    action = control.actions.get(timeout=0.2)
                except queue.Empty:
                    continue
                if (
                    control.paused_event.is_set()
                    and action.action_type != "bookmark"
                ):
                    action_result(
                        action,
                        "rejected",
                        "Interaction is paused.",
                        None,
                    )
                    continue
                command_result = None
                bookmark_path = None
                detail = action.detail
                if action.action_type == "tap":
                    x = round(float(detail["x"]) * width)
                    y = round(float(detail["y"]) * height)
                    command_result = _adb(
                        tools.adb,
                        serial,
                        ["shell", "input", "tap", str(x), str(y)],
                        runner,
                        10,
                    )
                elif action.action_type == "swipe":
                    command_result = _adb(
                        tools.adb,
                        serial,
                        [
                            "shell",
                            "input",
                            "swipe",
                            str(round(float(detail["start_x"]) * width)),
                            str(round(float(detail["start_y"]) * height)),
                            str(round(float(detail["end_x"]) * width)),
                            str(round(float(detail["end_y"]) * height)),
                            str(int(detail.get("duration_ms", 300))),
                        ],
                        runner,
                        10,
                    )
                elif action.action_type == "back":
                    command_result = _adb(
                        tools.adb,
                        serial,
                        ["shell", "input", "keyevent", "4"],
                        runner,
                        10,
                    )
                elif action.action_type == "home":
                    command_result = _adb(
                        tools.adb,
                        serial,
                        ["shell", "input", "keyevent", "3"],
                        runner,
                        10,
                    )
                elif action.action_type == "synthetic_text":
                    value = context.synthetic_profile["values"][
                        action.synthetic_value_key
                    ]
                    encoded = value.replace(" ", "%s")
                    command_result = _adb(
                        tools.adb,
                        serial,
                        ["shell", "input", "text", encoded],
                        runner,
                        10,
                    )
                elif action.action_type == "bookmark":
                    bookmark_path = output / f"bookmark-{action.id}.png"
                    ok = capture_frame(bookmark_path, update_live_frame=False)
                    action_result(
                        action,
                        "completed" if ok else "failed",
                        (
                            "Evidence bookmark screenshot captured."
                            if ok
                            else "Bookmark screenshot capture failed."
                        ),
                        bookmark_path if ok else None,
                    )
                    continue
                else:
                    action_result(
                        action,
                        "rejected",
                        "The action type is not available in the guided transport.",
                        None,
                    )
                    continue
                action_result(
                    action,
                    "completed" if command_result.returncode == 0 else "failed",
                    (
                        "Synthetic guided action sent to the sandbox."
                        if command_result.returncode == 0
                        else "The sandbox rejected the guided action."
                    ),
                    bookmark_path,
                )
    except GuidedSessionError as error:
        end_status = "failed"
        error_code = error.code
        error_message = str(error)
        partial_reasons.append(str(error))
    except Exception:
        end_status = "failed"
        error_code = "unexpected_error"
        error_message = "Guided execution failed unexpectedly."
        partial_reasons.append(error_message)
    finally:
        progress(88, "stopping", "Preserving evidence and restoring the sandbox.")
        if logcat_process and logcat_process.poll() is None:
            logcat_process.terminate()
            try:
                logcat_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logcat_process.kill()
        if video_process and video_process.poll() is None:
            video_process.terminate()
            try:
                video_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                video_process.kill()
        if tools.adb:
            capture_frame(output / "final-frame.png", update_live_frame=False)
            _write_command_text(
                output / "processes.txt",
                [str(tools.adb), "-s", serial, "shell", "ps", "-A"],
                15,
                runner,
            )
            _write_command_text(
                output / "services.txt",
                [
                    str(tools.adb),
                    "-s",
                    serial,
                    "shell",
                    "dumpsys",
                    "activity",
                    "services",
                    context.package_name,
                ],
                15,
                runner,
            )
            _write_command_text(
                output / "appops.txt",
                [
                    str(tools.adb),
                    "-s",
                    serial,
                    "shell",
                    "cmd",
                    "appops",
                    "get",
                    context.package_name,
                ],
                15,
                runner,
            )
            pid = _adb(
                tools.adb,
                serial,
                ["shell", "pidof", context.package_name],
                runner,
                10,
            )
            if pid.returncode == 0 and pid.output.split():
                _write_command_text(
                    output / "loaded-code.txt",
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
            after_path = output / "filesystem-after.txt"
            _write_command_text(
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
            before_path = output / "filesystem-before.txt"
            if before_path.is_file() and after_path.is_file():
                before_lines = set(
                    before_path.read_text(
                        encoding="utf-8",
                        errors="replace",
                    ).splitlines()
                )
                after_lines = set(
                    after_path.read_text(
                        encoding="utf-8",
                        errors="replace",
                    ).splitlines()
                )
                (output / "filesystem-diff.json").write_text(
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
            _adb(
                tools.adb,
                serial,
                ["pull", "/sdcard/apk-evidence-guided.mp4", str(output / "guided.mp4")],
                runner,
                30,
            )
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

    events.extend(_parse_logcat(logcat_path, context.package_name))
    events.extend(_parse_appops(output / "appops.txt"))
    events.extend(_pcap_network_events(pcap_path))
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
        if (
            not path.is_file()
            or path.stat().st_size == 0
            or path.name == "latest-frame.png"
            or path.name.startswith("bookmark-")
        ):
            continue
        total_size += path.stat().st_size
        if total_size > context.artifact_limit_bytes:
            path.unlink(missing_ok=True)
            partial_reasons.append("The artifact storage limit was reached.")
            continue
        artifacts.append(
            CollectedArtifact(
                path.stem.replace("-", "_"),
                path,
                mime_types.get(path.suffix.casefold(), "text/plain"),
            )
        )
    summary = {
        "action_policy": "Normalized controls and allowlisted synthetic text only.",
        "host_clipboard_enabled": False,
        "host_drag_drop_enabled": False,
        "arbitrary_file_transfer_enabled": False,
        "event_count": len(events),
        "artifact_count": len(artifacts),
        "partial_reasons": sorted(set(partial_reasons)),
    }
    if cleanup_status != "restored":
        end_status = "failed"
        error_code = "sandbox_restore_failed"
        error_message = "The clean sandbox state could not be restored."
    elif end_status == "stopped" and partial_reasons:
        end_status = "partial"
    return GuidedResult(
        status=end_status,
        cleanup_status=cleanup_status,
        summary=summary,
        events=events,
        artifacts=artifacts,
        error_code=error_code,
        error_message=error_message,
    )


class GuidedSessionManager:
    def __init__(
        self,
        settings: Settings,
        executor: GuidedExecutor | None = None,
        readiness_checker: Callable[[Settings], dict[str, Any]] | None = None,
    ) -> None:
        self.settings = settings
        self.executor = executor or _default_guided_execute
        self.readiness_checker = readiness_checker or scan_sandbox
        self.pool = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="guided-session",
        )
        self.lock = threading.Lock()
        self.controls: dict[str, GuidedControl] = {}

    def create(self, sample_id: str, consented: bool) -> dict[str, Any]:
        if not consented:
            raise GuidedSessionError(
                "consent_required",
                "Confirm that only synthetic test data will be used.",
            )
        sample = _sample(self.settings.database_path, sample_id)
        package_name, launcher = _identity_from_sample(sample)
        readiness = self.readiness_checker(self.settings)
        if not readiness["installation_enabled"]:
            raise GuidedSessionError(
                "sandbox_not_ready",
                "Guided execution is blocked until every sandbox safety check passes.",
            )
        profile = _selected_profile(self.settings.database_path)
        if (
            not profile
            or not profile["clean_snapshot_name"]
            or not profile["clean_snapshot_verified_at"]
        ):
            raise GuidedSessionError(
                "clean_snapshot_missing",
                "The approved sandbox has no verified clean snapshot.",
            )
        with connect(self.settings.database_path) as connection:
            active = connection.execute(
                """
                SELECT * FROM guided_sessions
                WHERE status IN (
                    'waiting', 'starting', 'active', 'paused', 'stopping'
                )
                ORDER BY created_at DESC
                LIMIT 1
                """
            ).fetchone()
            if active:
                if active["sample_id"] == sample_id:
                    return _session_response(connection, active)
                raise GuidedSessionError(
                    "session_already_active",
                    "Another guided sandbox session is already active.",
                )
            session_id = str(uuid.uuid4())
            output = _safe_output_directory(
                self.settings,
                sample,
                session_id,
            )
            synthetic = _synthetic_profile(session_id)
            timestamp = _now()
            provision_action_id = str(uuid.uuid4())
            try:
                connection.execute(
                    """
                    INSERT INTO guided_sessions (
                        id, sample_id, sandbox_profile_id, status, progress,
                        message, package_name, launcher_activity,
                        session_timeout_seconds, synthetic_profile_json,
                        consented_at, output_directory, created_at
                    )
                    VALUES (?, ?, ?, 'waiting', 0, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        sample_id,
                        profile["id"],
                        "Waiting for the isolated session worker.",
                        package_name,
                        launcher,
                        self.settings.guided_session_timeout_seconds,
                        json.dumps(synthetic, sort_keys=True),
                        timestamp,
                        str(output),
                        timestamp,
                    ),
                )
            except sqlite3.IntegrityError as error:
                active_after_conflict = connection.execute(
                    """
                    SELECT id FROM guided_sessions
                    WHERE status IN (
                        'waiting', 'starting', 'active', 'paused', 'stopping'
                    )
                    LIMIT 1
                    """
                ).fetchone()
                if active_after_conflict is None:
                    raise
                raise GuidedSessionError(
                    "session_already_active",
                    "Another guided sandbox session is already active.",
                ) from error
            connection.execute(
                """
                INSERT INTO guided_actions (
                    id, session_id, action_type, detail_json,
                    result_status, occurred_at
                )
                VALUES (?, ?, 'synthetic_provision', ?, 'queued', ?)
                """,
                (
                    provision_action_id,
                    session_id,
                    json.dumps({"profile_label": synthetic["label"]}),
                    timestamp,
                ),
            )
            connection.execute(
                "UPDATE samples SET dynamic_status = 'queued' WHERE id = ?",
                (sample_id,),
            )
            row = connection.execute(
                "SELECT * FROM guided_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            response = _session_response(connection, row)
        control = GuidedControl(
            actions=queue.Queue(),
            stop_event=threading.Event(),
            emergency_event=threading.Event(),
            paused_event=threading.Event(),
        )
        with self.lock:
            self.controls[session_id] = control
        self.pool.submit(self._run, session_id, provision_action_id)
        record_event(
            self.settings.database_path,
            "guided_session_started",
            f"session_id={session_id};sample_id={sample_id};synthetic_only=true",
        )
        return response

    def action(
        self,
        session_id: str,
        action_type: str,
        detail: dict[str, Any],
        synthetic_value_key: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            control = self.controls.get(session_id)
        current = get_guided_session(self.settings.database_path, session_id)
        if current["status"] in TERMINAL_STATUSES:
            raise GuidedSessionError(
                "session_finished",
                "The guided session has already ended.",
            )
        if control is None:
            raise GuidedSessionError(
                "session_unavailable",
                "The guided session worker is unavailable.",
            )
        if action_type == "synthetic_text":
            if synthetic_value_key not in SYNTHETIC_KEYS:
                raise GuidedSessionError(
                    "synthetic_value_required",
                    "Select one generated synthetic value; arbitrary text is blocked.",
                )
            detail = {"source": "generated_synthetic_profile"}
        elif synthetic_value_key is not None:
            raise GuidedSessionError(
                "synthetic_value_not_allowed",
                "Synthetic values are accepted only for the text action.",
            )
        if action_type in {"tap", "swipe"}:
            coordinate_keys = (
                {"x", "y"}
                if action_type == "tap"
                else {"start_x", "start_y", "end_x", "end_y"}
            )
            if any(
                key not in detail
                or not 0 <= float(detail[key]) <= 1
                for key in coordinate_keys
            ):
                raise GuidedSessionError(
                    "invalid_coordinates",
                    "Guided coordinates must be normalized between zero and one.",
                )
        if current["status"] == "paused":
            allowed = {
                "resume",
                "note",
                "bookmark",
                "stop",
                "emergency_stop",
            }
        elif current["status"] == "active":
            allowed = {
                *INTERACTION_ACTIONS,
                "note",
                "pause",
                "stop",
                "emergency_stop",
            }
        else:
            allowed = {"note", "stop", "emergency_stop"}
        if action_type not in allowed:
            raise GuidedSessionError(
                "action_not_allowed",
                "That action is not available in the current session state.",
            )
        if action_type in {"note", "bookmark"}:
            title = str(detail.get("title") or "").strip()
            note = str(detail.get("note") or "").strip()
            if action_type == "bookmark" and not title:
                raise GuidedSessionError(
                    "bookmark_title_required",
                    "Give the evidence bookmark a title.",
                )
            if len(title) > 120 or len(note) > 1000:
                raise GuidedSessionError(
                    "note_too_long",
                    "Bookmark titles and notes must stay within the evidence limits.",
                )
            detail = {"title": title, "note": note}
        action_id = str(uuid.uuid4())
        timestamp = _now()
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                INSERT INTO guided_actions (
                    id, session_id, action_type, detail_json,
                    synthetic_value_key, result_status, occurred_at
                )
                VALUES (?, ?, ?, ?, ?, 'queued', ?)
                """,
                (
                    action_id,
                    session_id,
                    action_type,
                    json.dumps(detail, sort_keys=True),
                    synthetic_value_key,
                    timestamp,
                ),
            )
        command = GuidedActionCommand(
            action_id,
            action_type,
            detail,
            synthetic_value_key,
        )
        if action_type == "pause":
            control.paused_event.set()
            self._state_action(
                command,
                "paused",
                "Guided input is paused; evidence capture continues.",
            )
        elif action_type == "resume":
            control.paused_event.clear()
            self._state_action(
                command,
                "active",
                "Guided input resumed.",
            )
        elif action_type == "note":
            self._complete_action(
                command,
                "completed",
                "Officer note preserved without entering the sandbox.",
                None,
            )
        elif action_type in {"stop", "emergency_stop"}:
            if action_type == "emergency_stop":
                control.emergency_event.set()
            self._state_action(
                command,
                "stopping",
                (
                    "Emergency termination requested; restoring the sandbox."
                    if action_type == "emergency_stop"
                    else "Session stop requested; preserving evidence."
                ),
            )
            control.stop_event.set()
        else:
            control.actions.put(command)
        return get_guided_session(self.settings.database_path, session_id)

    def _state_action(
        self,
        action: GuidedActionCommand,
        status: str,
        message: str,
    ) -> None:
        timestamp = _now()
        session_id = self._session_id(action.id)
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE guided_sessions
                SET status = ?, message = ?
                WHERE id = ?
                """,
                (status, message, session_id),
            )
            connection.execute(
                """
                UPDATE guided_actions
                SET result_status = 'completed', result_detail = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                (message, timestamp, action.id),
            )

    def _session_id(self, action_id: str) -> str:
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                "SELECT session_id FROM guided_actions WHERE id = ?",
                (action_id,),
            ).fetchone()
        if row is None:
            raise GuidedSessionNotFoundError(action_id)
        return row["session_id"]

    def _complete_action(
        self,
        action: GuidedActionCommand,
        result_status: str,
        result_detail: str,
        bookmark_path: Path | None,
    ) -> None:
        timestamp = _now()
        session_id = self._session_id(action.id)
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE guided_actions
                SET result_status = ?, result_detail = ?, completed_at = ?
                WHERE id = ?
                """,
                (result_status, result_detail, timestamp, action.id),
            )
            if bookmark_path and bookmark_path.is_file():
                artifact_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO guided_artifacts (
                        id, session_id, artifact_type, filename,
                        evidence_path, mime_type, sha256, file_size, created_at
                    )
                    VALUES (?, ?, 'bookmark_screenshot', ?, ?, 'image/png', ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        session_id,
                        bookmark_path.name,
                        str(bookmark_path),
                        _sha256(bookmark_path),
                        bookmark_path.stat().st_size,
                        timestamp,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO guided_bookmarks (
                        id, session_id, action_id, artifact_id,
                        title, note, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        session_id,
                        action.id,
                        artifact_id,
                        action.detail["title"],
                        action.detail.get("note") or None,
                        timestamp,
                    ),
                )

    def _progress(
        self,
        session_id: str,
        progress: int,
        status: str,
        message: str,
    ) -> None:
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE guided_sessions
                SET progress = ?, status = ?, message = ?,
                    started_at = COALESCE(started_at, ?)
                WHERE id = ?
                """,
                (progress, status, message, _now(), session_id),
            )
            connection.execute(
                """
                UPDATE samples
                SET dynamic_status = 'running'
                WHERE id = (
                    SELECT sample_id FROM guided_sessions WHERE id = ?
                )
                """,
                (session_id,),
            )

    def _context(
        self,
        session_id: str,
        provision_action_id: str,
    ) -> GuidedContext:
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                """
                SELECT g.*, s.evidence_path
                FROM guided_sessions g
                JOIN samples s ON s.id = g.sample_id
                WHERE g.id = ?
                """,
                (session_id,),
            ).fetchone()
            if row is None:
                raise GuidedSessionNotFoundError(session_id)
            profile = connection.execute(
                "SELECT * FROM sandbox_profiles WHERE id = ?",
                (row["sandbox_profile_id"],),
            ).fetchone()
        profile_value = dict(profile)
        profile_value["_database_path"] = str(self.settings.database_path)
        return GuidedContext(
            session_id=session_id,
            sample_id=row["sample_id"],
            apk_path=Path(row["evidence_path"]),
            output_directory=Path(row["output_directory"]),
            package_name=row["package_name"],
            launcher_activity=row["launcher_activity"],
            profile=profile_value,
            synthetic_profile=json.loads(row["synthetic_profile_json"]),
            timeout_seconds=row["session_timeout_seconds"],
            artifact_limit_bytes=self.settings.dynamic_max_artifact_bytes,
            frame_interval_seconds=self.settings.guided_frame_interval_seconds,
            provision_action_id=provision_action_id,
        )

    def _persist_result(
        self,
        session_id: str,
        result: GuidedResult,
    ) -> None:
        timestamp = _now()
        final_status = (
            result.status
            if result.cleanup_status == "restored"
            else "failed"
        )
        with connect(self.settings.database_path) as connection:
            existing_paths = {
                row["evidence_path"]
                for row in connection.execute(
                    "SELECT evidence_path FROM guided_artifacts WHERE session_id = ?",
                    (session_id,),
                ).fetchall()
            }
            connection.execute(
                """
                UPDATE guided_sessions
                SET status = ?, progress = 100, message = ?,
                    cleanup_status = ?, error_code = ?, error_message = ?,
                    summary_json = ?, completed_at = ?
                WHERE id = ?
                """,
                (
                    final_status,
                    (
                        "Guided evidence preserved and sandbox restored."
                        if final_status != "failed"
                        else "Guided evidence preserved, but the session failed."
                    ),
                    result.cleanup_status,
                    (
                        "sandbox_restore_failed"
                        if result.cleanup_status != "restored"
                        else result.error_code
                    ),
                    (
                        "The clean sandbox state could not be restored."
                        if result.cleanup_status != "restored"
                        else result.error_message
                    ),
                    json.dumps(result.summary, sort_keys=True),
                    timestamp,
                    session_id,
                ),
            )
            connection.execute(
                """
                UPDATE guided_actions
                SET result_status = 'rejected',
                    result_detail = 'Session ended before the action completed.',
                    completed_at = ?
                WHERE session_id = ? AND result_status = 'queued'
                """,
                (timestamp, session_id),
            )
            connection.executemany(
                """
                INSERT INTO guided_events (
                    id, session_id, event_type, category, source,
                    confidence, detail_json, observed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(uuid.uuid4()),
                        session_id,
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
                INSERT INTO guided_artifacts (
                    id, session_id, artifact_type, filename, evidence_path,
                    mime_type, sha256, file_size, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(uuid.uuid4()),
                        session_id,
                        artifact.artifact_type,
                        artifact.path.name,
                        str(artifact.path),
                        artifact.mime_type,
                        _sha256(artifact.path),
                        artifact.path.stat().st_size,
                        timestamp,
                    )
                    for artifact in result.artifacts
                    if str(artifact.path) not in existing_paths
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
                    SELECT sample_id FROM guided_sessions WHERE id = ?
                )
                """,
                (
                    (
                        "completed"
                        if final_status in {"stopped", "emergency_stopped"}
                        else "partial"
                        if final_status == "partial"
                        else "failed"
                    ),
                    session_id,
                ),
            )
        record_event(
            self.settings.database_path,
            "guided_session_completed",
            (
                f"session_id={session_id};status={final_status};"
                f"cleanup={result.cleanup_status}"
            ),
        )

    def _run(self, session_id: str, provision_action_id: str) -> None:
        with self.lock:
            control = self.controls[session_id]
        try:
            result = self.executor(
                self._context(session_id, provision_action_id),
                control,
                lambda value, status, message: self._progress(
                    session_id,
                    value,
                    status,
                    message,
                ),
                self._complete_action,
            )
            self._persist_result(session_id, result)
        except Exception as error:
            result = GuidedResult(
                status="failed",
                cleanup_status="failed",
                summary={"partial_reasons": ["Guided worker failed unexpectedly."]},
                events=[],
                artifacts=[],
                error_code="unexpected_error",
                error_message="Guided execution failed unexpectedly.",
            )
            self._persist_result(session_id, result)
            record_event(
                self.settings.database_path,
                "guided_session_internal_error",
                f"session_id={session_id};error={type(error).__name__}",
            )
        finally:
            with self.lock:
                self.controls.pop(session_id, None)

    def shutdown(self) -> None:
        with self.lock:
            for control in self.controls.values():
                control.emergency_event.set()
                control.stop_event.set()
        self.pool.shutdown(wait=True, cancel_futures=True)
