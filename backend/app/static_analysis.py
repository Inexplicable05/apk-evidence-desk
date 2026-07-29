from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from .config import Settings
from .db import connect

CommandBuilder = Callable[[Path, Path], list[str]]
TERMINAL_STATUSES = {"partial", "completed", "failed", "cancelled"}


class StaticAnalysisError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class StaticJobNotFoundError(LookupError):
    pass


class StaticSampleNotFoundError(LookupError):
    pass


class StaticAnalysisCancelled(RuntimeError):
    pass


class StaticAnalysisInterrupted(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def _default_command(apk_path: Path, output_directory: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "backend.app.static_worker",
        "--apk",
        str(apk_path),
        "--output-dir",
        str(output_directory),
    ]


def _job_from_row(row: sqlite3.Row) -> dict:
    result = json.loads(row["result_json"]) if row["result_json"] else None
    return {
        "id": row["id"],
        "sample_id": row["sample_id"],
        "status": row["status"],
        "progress": row["progress"],
        "message": row["message"],
        "error_code": row["error_code"],
        "partial_reason": row["partial_reason"],
        "tool_name": row["tool_name"],
        "tool_version": row["tool_version"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "result": result,
    }


def get_static_job(database_path: Path, job_id: str) -> dict:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM static_analysis_jobs WHERE id = ?",
            (job_id,),
        ).fetchone()
    if row is None:
        raise StaticJobNotFoundError(job_id)
    return _job_from_row(row)


def list_static_samples(database_path: Path) -> list[dict]:
    with connect(database_path) as connection:
        rows = connection.execute(
            """
            SELECT
                s.id AS sample_id,
                s.case_id,
                s.apk_filename,
                s.sha256,
                s.file_size,
                s.static_status,
                c.case_number,
                c.title AS case_title,
                j.id AS job_id,
                j.status AS job_status,
                j.progress AS job_progress,
                j.message AS job_message,
                j.error_code AS job_error_code,
                j.partial_reason AS job_partial_reason,
                j.tool_name AS job_tool_name,
                j.tool_version AS job_tool_version,
                j.created_at AS job_created_at,
                j.started_at AS job_started_at,
                j.completed_at AS job_completed_at,
                j.result_json AS job_result_json
            FROM samples s
            JOIN cases c ON c.id = s.case_id
            LEFT JOIN static_analysis_jobs j
                ON j.id = (
                    SELECT latest.id
                    FROM static_analysis_jobs latest
                    WHERE latest.sample_id = s.id
                    ORDER BY latest.created_at DESC
                    LIMIT 1
                )
            ORDER BY c.updated_at DESC, s.created_at DESC
            """
        ).fetchall()

    samples = []
    for row in rows:
        latest_job = None
        if row["job_id"]:
            latest_job = {
                "id": row["job_id"],
                "sample_id": row["sample_id"],
                "status": row["job_status"],
                "progress": row["job_progress"],
                "message": row["job_message"],
                "error_code": row["job_error_code"],
                "partial_reason": row["job_partial_reason"],
                "tool_name": row["job_tool_name"],
                "tool_version": row["job_tool_version"],
                "created_at": row["job_created_at"],
                "started_at": row["job_started_at"],
                "completed_at": row["job_completed_at"],
                "result": (
                    json.loads(row["job_result_json"])
                    if row["job_result_json"]
                    else None
                ),
            }
        samples.append(
            {
                "sample_id": row["sample_id"],
                "case_id": row["case_id"],
                "case_number": row["case_number"],
                "case_title": row["case_title"],
                "apk_filename": row["apk_filename"],
                "sha256": row["sha256"],
                "file_size": row["file_size"],
                "static_status": row["static_status"],
                "latest_job": latest_job,
            }
        )
    return samples


class StaticAnalysisManager:
    def __init__(
        self,
        settings: Settings,
        command_builder: CommandBuilder | None = None,
    ) -> None:
        self.settings = settings
        self.command_builder = command_builder or _default_command
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="core-static-analysis"
        )
        self.lock = threading.Lock()
        self.cancel_events: dict[str, threading.Event] = {}
        self.processes: dict[str, subprocess.Popen[str]] = {}
        self.stopping = threading.Event()
        self._resume_pending_jobs()

    def _sample(self, sample_id: str) -> sqlite3.Row:
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                """
                SELECT
                    s.id, s.case_id, s.sha256, s.evidence_path,
                    s.static_status,
                    c.evidence_path AS case_evidence_path
                FROM samples s
                JOIN cases c ON c.id = s.case_id
                WHERE s.id = ?
                """,
                (sample_id,),
            ).fetchone()
        if row is None:
            raise StaticSampleNotFoundError(sample_id)
        return row

    def _resume_pending_jobs(self) -> None:
        with connect(self.settings.database_path) as connection:
            rows = connection.execute(
                """
                SELECT id FROM static_analysis_jobs
                WHERE status IN ('queued', 'running')
                ORDER BY created_at
                """
            ).fetchall()
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET
                    status = 'queued',
                    progress = 0,
                    message = 'Queued to resume after service restart.',
                    started_at = NULL
                WHERE status = 'running'
                """
            )
        for row in rows:
            self._submit(row["id"])

    def _submit(self, job_id: str) -> None:
        with self.lock:
            self.cancel_events[job_id] = threading.Event()
        self.executor.submit(self._run, job_id)

    def create(self, sample_id: str) -> dict:
        sample = self._sample(sample_id)
        apk_path = Path(sample["evidence_path"] or "")
        if not apk_path.is_file():
            raise StaticAnalysisError(
                "evidence_missing",
                "The preserved APK evidence file is unavailable.",
            )
        with connect(self.settings.database_path) as connection:
            active = connection.execute(
                """
                SELECT * FROM static_analysis_jobs
                WHERE sample_id = ? AND status IN ('queued', 'running')
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (sample_id,),
            ).fetchone()
            if active:
                return _job_from_row(active)

            job_id = str(uuid.uuid4())
            timestamp = _now()
            connection.execute(
                """
                INSERT INTO static_analysis_jobs (
                    id, sample_id, status, progress, message, error_code,
                    partial_reason, tool_name, tool_version,
                    previous_sample_status, result_json, created_at,
                    started_at, completed_at
                )
                VALUES (
                    ?, ?, 'queued', 0, 'Static analysis is queued.', NULL,
                    NULL, 'Androguard', NULL, ?, NULL, ?, NULL, NULL
                )
                """,
                (job_id, sample_id, sample["static_status"], timestamp),
            )
            connection.execute(
                "UPDATE samples SET static_status = 'queued' WHERE id = ?",
                (sample_id,),
            )
            connection.execute(
                "UPDATE cases SET updated_at = ? WHERE id = ?",
                (timestamp, sample["case_id"]),
            )
        self._submit(job_id)
        return get_static_job(self.settings.database_path, job_id)

    def retry(self, job_id: str) -> dict:
        job = get_static_job(self.settings.database_path, job_id)
        if job["status"] not in TERMINAL_STATUSES:
            return job
        return self.create(job["sample_id"])

    def cancel(self, job_id: str) -> dict:
        job = get_static_job(self.settings.database_path, job_id)
        if job["status"] in TERMINAL_STATUSES:
            return job
        with self.lock:
            cancel_event = self.cancel_events.get(job_id)
        if cancel_event:
            cancel_event.set()
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET message = 'Cancelling static analysis...'
                WHERE id = ? AND status IN ('queued', 'running')
                """,
                (job_id,),
            )
        return get_static_job(self.settings.database_path, job_id)

    def _analysis_directory(
        self, sample: sqlite3.Row, job_id: str
    ) -> tuple[Path, Path]:
        apk_path = Path(sample["evidence_path"] or "").resolve(strict=True)
        case_root = Path(sample["case_evidence_path"] or "").resolve(strict=True)
        if not apk_path.is_relative_to(case_root):
            raise StaticAnalysisError(
                "unsafe_evidence_path",
                "The sample path is outside its case evidence directory.",
            )
        output_directory = case_root / "analysis" / "static" / job_id
        return apk_path, output_directory

    def _set_running(self, job_id: str, sample_id: str) -> None:
        timestamp = _now()
        with connect(self.settings.database_path) as connection:
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET
                    status = 'running',
                    progress = 12,
                    message = 'Reading the APK without executing it.',
                    started_at = ?
                WHERE id = ?
                """,
                (timestamp, job_id),
            )
            connection.execute(
                "UPDATE samples SET static_status = 'running' WHERE id = ?",
                (sample_id,),
            )

    def _terminate(self, process: subprocess.Popen[str]) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def _run_process(
        self,
        job_id: str,
        command: list[str],
        output_directory: Path,
    ) -> tuple[int, str, str]:
        project_root = Path(__file__).resolve().parents[2]
        process = subprocess.Popen(
            command,
            cwd=project_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.lock:
            self.processes[job_id] = process
            cancel_event = self.cancel_events[job_id]
        started = time.monotonic()
        while process.poll() is None:
            if self.stopping.is_set():
                self._terminate(process)
                stdout, stderr = process.communicate()
                (output_directory / "worker.log").write_text(
                    "\n".join(part for part in (stdout, stderr) if part),
                    encoding="utf-8",
                )
                raise StaticAnalysisInterrupted()
            if cancel_event.is_set():
                self._terminate(process)
                stdout, stderr = process.communicate()
                (output_directory / "worker.log").write_text(
                    "\n".join(part for part in (stdout, stderr) if part),
                    encoding="utf-8",
                )
                raise StaticAnalysisCancelled()
            if (
                time.monotonic() - started
                > self.settings.static_analysis_timeout_seconds
            ):
                self._terminate(process)
                stdout, stderr = process.communicate()
                (output_directory / "worker.log").write_text(
                    "\n".join(part for part in (stdout, stderr) if part),
                    encoding="utf-8",
                )
                raise StaticAnalysisError(
                    "analysis_timeout",
                    "Static analysis exceeded its time limit.",
                )
            elapsed = time.monotonic() - started
            progress = min(82, 18 + int(elapsed))
            with connect(self.settings.database_path) as connection:
                connection.execute(
                    """
                    UPDATE static_analysis_jobs
                    SET progress = ?, message = ?
                    WHERE id = ?
                    """,
                    (
                        progress,
                        (
                            "Indexing identity, app setup, embedded files, "
                            "and code clues."
                        ),
                        job_id,
                    ),
                )
            time.sleep(0.2)
        stdout, stderr = process.communicate()
        output_directory.mkdir(parents=True, exist_ok=True)
        (output_directory / "worker.log").write_text(
            "\n".join(part for part in (stdout, stderr) if part),
            encoding="utf-8",
        )
        return process.returncode, stdout, stderr

    def _artifact_records(
        self,
        job_id: str,
        sample_id: str,
        output_directory: Path,
        tool_version: str | None,
    ) -> list[dict]:
        records = []
        type_by_name = {
            "manifest.xml": ("decoded_manifest", "Androguard"),
            "result.json": ("normalized_result", "Androguard"),
            "advanced-result.json": (
                "advanced_normalized_result",
                "Androguard",
            ),
            "advanced-source-index.json": (
                "advanced_source_index",
                "Androguard",
            ),
            "apksigner.txt": ("signature_verification", "apksigner"),
            "worker.log": ("worker_log", "Static analysis worker"),
        }
        for path in sorted(output_directory.iterdir()):
            if not path.is_file():
                continue
            artifact_type, tool_name = type_by_name.get(
                path.name, ("raw_output", "Static analysis worker")
            )
            records.append(
                {
                    "id": str(uuid.uuid4()),
                    "job_id": job_id,
                    "sample_id": sample_id,
                    "artifact_type": artifact_type,
                    "tool_name": tool_name,
                    "tool_version": (
                        tool_version if tool_name == "Androguard" else None
                    ),
                    "evidence_path": str(path),
                    "sha256": _sha256(path),
                    "file_size": path.stat().st_size,
                }
            )
        return records

    def _persist_terminal_artifacts(
        self,
        job_id: str,
        sample_id: str,
        output_directory: Path | None,
    ) -> None:
        if not output_directory or not output_directory.is_dir():
            return
        artifacts = self._artifact_records(
            job_id, sample_id, output_directory, None
        )
        timestamp = _now()
        with connect(self.settings.database_path) as connection:
            for artifact in artifacts:
                connection.execute(
                    """
                    INSERT INTO analysis_artifacts (
                        id, job_id, sample_id, artifact_type, tool_name,
                        tool_version, evidence_path, sha256, file_size,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact["id"],
                        artifact["job_id"],
                        artifact["sample_id"],
                        artifact["artifact_type"],
                        artifact["tool_name"],
                        artifact["tool_version"],
                        artifact["evidence_path"],
                        artifact["sha256"],
                        artifact["file_size"],
                        timestamp,
                    ),
                )

    def _evidence_records(
        self,
        job_id: str,
        sample_id: str,
        sample_sha256: str,
        result: dict,
        artifacts: list[dict],
        timestamp: str,
    ) -> list[tuple]:
        artifact_ids = {
            item["artifact_type"]: item["id"] for item in artifacts
        }
        manifest_artifact = artifact_ids["decoded_manifest"]
        result_artifact = artifact_ids["normalized_result"]
        tool_version = result["tool"]["version"]
        records: list[tuple] = []

        def add(
            category: str,
            evidence_type: str,
            display_name: str,
            value,
            claim_label: str,
            source_artifact_id: str,
        ) -> None:
            records.append(
                (
                    str(uuid.uuid4()),
                    job_id,
                    sample_id,
                    category,
                    evidence_type,
                    display_name,
                    json.dumps(value, ensure_ascii=True),
                    claim_label,
                    source_artifact_id,
                    "Androguard",
                    tool_version,
                    timestamp,
                )
            )

        identity_names = {
            "app_name": "App name",
            "package_name": "Package name",
            "version_name": "Version name",
            "version_code": "Version code",
            "minimum_sdk": "Minimum Android SDK",
            "target_sdk": "Target Android SDK",
            "main_activity": "Main activity",
            "architectures": "CPU architectures",
            "dex_files": "DEX files",
            "native_libraries": "Native libraries",
        }
        for key, display_name in identity_names.items():
            add(
                "identity",
                key,
                display_name,
                result["identity"].get(key),
                "Found in APK",
                manifest_artifact,
            )
        add(
            "indicator",
            "hash",
            "APK SHA-256",
            {
                "type": "Hash",
                "value": sample_sha256,
                "sensitive": False,
                "sources": ["Preserved APK"],
                "occurrences": 1,
                "claim_label": "Found in APK",
                "review_status": "Needs Expert Review",
            },
            "Found in APK",
            result_artifact,
        )
        add(
            "signature",
            "signing_summary",
            "Signing schemes and integrity",
            result["signature"],
            "Found in APK",
            result_artifact,
        )
        for certificate in result["signature"]["certificates"]:
            add(
                "signature",
                "certificate",
                "Signing certificate",
                certificate,
                "Found in APK",
                result_artifact,
            )
        for permission in result["permissions"]:
            add(
                "permission",
                "requested_permission",
                permission["short_name"].title(),
                permission,
                "Requested by APK",
                manifest_artifact,
            )
        for component in result["components"]:
            add(
                "component",
                component["kind"].replace(" ", "_"),
                component["name"],
                component,
                "Found in APK",
                manifest_artifact,
            )
        for behavior in result["behaviors"]:
            add(
                "behavior",
                behavior["id"],
                behavior["label"],
                behavior,
                behavior["claim_label"],
                manifest_artifact,
            )
        configuration_names = {
            "debuggable": "Debug mode",
            "allow_backup": "Application backup",
            "uses_cleartext_traffic": "Cleartext network traffic",
            "network_security_config": "Network security configuration",
        }
        for key, display_name in configuration_names.items():
            add(
                "behavior",
                key,
                display_name,
                result["configuration"].get(key),
                "Found in APK",
                manifest_artifact,
            )
        advanced = result.get("advanced")
        if advanced:
            advanced_artifact = artifact_ids["advanced_normalized_result"]
            source_index_artifact = artifact_ids["advanced_source_index"]
            add(
                "advanced_inventory",
                "archive_inventory",
                "APK file inventory",
                advanced["inventory"],
                "Found in APK",
                advanced_artifact,
            )
            add(
                "advanced_inventory",
                "code_index",
                "Code and string index",
                advanced["code_index"],
                "Found in code",
                source_index_artifact,
            )
            for finding in advanced["findings"]:
                add(
                    "code_finding",
                    finding["id"],
                    finding["title"],
                    finding,
                    finding["claim_label"],
                    source_index_artifact,
                )
            for indicator in advanced["indicators"]:
                add(
                    "indicator",
                    indicator["type"].lower().replace(" ", "_"),
                    indicator["type"],
                    indicator,
                    indicator["claim_label"],
                    source_index_artifact,
                )
            for sdk in advanced["sdks"]:
                add(
                    "sdk",
                    "third_party_sdk",
                    sdk["name"],
                    sdk,
                    sdk["claim_label"],
                    source_index_artifact,
                )
            for protection in advanced["protections"]:
                add(
                    "protection",
                    protection["id"],
                    protection["title"],
                    protection,
                    protection["claim_label"],
                    source_index_artifact,
                )
            for check in advanced["integrity_checks"]:
                add(
                    "integrity",
                    check["id"],
                    check["title"],
                    check,
                    check["claim_label"],
                    advanced_artifact,
                )
            for adapter in advanced["adapters"]:
                add(
                    "tool_coverage",
                    adapter["id"],
                    adapter["name"],
                    adapter,
                    "Analysis coverage",
                    advanced_artifact,
                )
        return records

    def _persist_result(
        self,
        job_id: str,
        sample: sqlite3.Row,
        result: dict,
        output_directory: Path,
    ) -> None:
        timestamp = _now()
        tool_version = result["tool"]["version"]
        artifacts = self._artifact_records(
            job_id, sample["id"], output_directory, tool_version
        )
        evidence = self._evidence_records(
            job_id,
            sample["id"],
            sample["sha256"],
            result,
            artifacts,
            timestamp,
        )
        partial_reasons = result.get("partial_reasons", [])
        status = "partial" if partial_reasons else "completed"
        message = (
            "Static evidence extracted; one or more checks need attention."
            if status == "partial"
            else "Core and advanced static evidence extracted."
        )
        with connect(self.settings.database_path) as connection:
            connection.execute("BEGIN")
            for artifact in artifacts:
                connection.execute(
                    """
                    INSERT INTO analysis_artifacts (
                        id, job_id, sample_id, artifact_type, tool_name,
                        tool_version, evidence_path, sha256, file_size,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact["id"],
                        artifact["job_id"],
                        artifact["sample_id"],
                        artifact["artifact_type"],
                        artifact["tool_name"],
                        artifact["tool_version"],
                        artifact["evidence_path"],
                        artifact["sha256"],
                        artifact["file_size"],
                        timestamp,
                    ),
                )
            connection.executemany(
                """
                INSERT INTO static_evidence (
                    id, job_id, sample_id, category, evidence_type,
                    display_name, value_json, claim_label,
                    source_artifact_id, tool_name, tool_version, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                evidence,
            )
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET
                    status = ?,
                    progress = 100,
                    message = ?,
                    partial_reason = ?,
                    tool_version = ?,
                    result_json = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    message,
                    " ".join(partial_reasons) if partial_reasons else None,
                    tool_version,
                    json.dumps(result, ensure_ascii=True),
                    timestamp,
                    job_id,
                ),
            )
            connection.execute(
                """
                UPDATE samples
                SET
                    static_status = ?,
                    report_status = CASE
                        WHEN report_status = 'available' THEN 'outdated'
                        ELSE report_status
                    END
                WHERE id = ?
                """,
                (status, sample["id"]),
            )
            connection.execute(
                "UPDATE cases SET updated_at = ? WHERE id = ?",
                (timestamp, sample["case_id"]),
            )
            connection.execute(
                """
                INSERT INTO audit_log (occurred_at, action, detail)
                VALUES (?, 'static_analysis_completed', ?)
                """,
                (timestamp, f"job={job_id};status={status}"),
            )
            connection.commit()

    def _mark_terminal(
        self,
        job_id: str,
        status: str,
        message: str,
        error_code: str | None,
    ) -> None:
        timestamp = _now()
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                """
                SELECT sample_id, previous_sample_status
                FROM static_analysis_jobs WHERE id = ?
                """,
                (job_id,),
            ).fetchone()
            if row is None:
                return
            sample_status = (
                "failed"
                if status == "failed"
                else row["previous_sample_status"]
            )
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET
                    status = ?,
                    progress = CASE WHEN ? = 'cancelled' THEN progress ELSE 100 END,
                    message = ?,
                    error_code = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                (status, status, message, error_code, timestamp, job_id),
            )
            connection.execute(
                "UPDATE samples SET static_status = ? WHERE id = ?",
                (sample_status, row["sample_id"]),
            )
            if status == "failed":
                connection.execute(
                    """
                    UPDATE samples
                    SET report_status = 'outdated'
                    WHERE id = ? AND report_status = 'available'
                    """,
                    (row["sample_id"],),
                )
            connection.execute(
                """
                INSERT INTO audit_log (occurred_at, action, detail)
                VALUES (?, ?, ?)
                """,
                (
                    timestamp,
                    f"static_analysis_{status}",
                    f"job={job_id};error={error_code or 'none'}",
                ),
            )

    def _mark_interrupted(self, job_id: str) -> None:
        with connect(self.settings.database_path) as connection:
            row = connection.execute(
                "SELECT sample_id FROM static_analysis_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            connection.execute(
                """
                UPDATE static_analysis_jobs
                SET
                    status = 'queued',
                    progress = 0,
                    message = 'Queued to resume when the service starts.',
                    started_at = NULL
                WHERE id = ?
                """,
                (job_id,),
            )
            if row:
                connection.execute(
                    "UPDATE samples SET static_status = 'queued' WHERE id = ?",
                    (row["sample_id"],),
                )

    def _run(self, job_id: str) -> None:
        sample = None
        output_directory = None
        try:
            job = get_static_job(self.settings.database_path, job_id)
            with self.lock:
                cancel_event = self.cancel_events[job_id]
            if cancel_event.is_set():
                raise StaticAnalysisCancelled()
            sample = self._sample(job["sample_id"])
            apk_path, output_directory = self._analysis_directory(
                sample, job_id
            )
            if output_directory.exists():
                shutil.rmtree(output_directory)
            output_directory.mkdir(parents=True, exist_ok=False)
            self._set_running(job_id, sample["id"])
            return_code, _stdout, stderr = self._run_process(
                job_id,
                self.command_builder(apk_path, output_directory),
                output_directory,
            )
            if return_code != 0:
                raise StaticAnalysisError(
                    "worker_failed",
                    (
                        "The APK parser could not extract core evidence."
                        if not stderr.strip()
                        else "The APK parser reported an extraction failure."
                    ),
                )
            result_path = output_directory / "result.json"
            if not result_path.is_file():
                raise StaticAnalysisError(
                    "result_missing",
                    "The static worker did not produce a normalized result.",
                )
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self._persist_result(job_id, sample, result, output_directory)
        except StaticAnalysisCancelled:
            if sample:
                self._persist_terminal_artifacts(
                    job_id, sample["id"], output_directory
                )
            self._mark_terminal(
                job_id,
                "cancelled",
                "Static analysis was cancelled.",
                "cancelled",
            )
        except StaticAnalysisInterrupted:
            self._mark_interrupted(job_id)
        except StaticAnalysisError as error:
            if sample:
                self._persist_terminal_artifacts(
                    job_id, sample["id"], output_directory
                )
            self._mark_terminal(job_id, "failed", str(error), error.code)
        except Exception:
            if sample:
                self._persist_terminal_artifacts(
                    job_id, sample["id"], output_directory
                )
            self._mark_terminal(
                job_id,
                "failed",
                "Static analysis failed unexpectedly.",
                "unexpected_error",
            )
        finally:
            with self.lock:
                self.processes.pop(job_id, None)
                self.cancel_events.pop(job_id, None)

    def shutdown(self) -> None:
        self.stopping.set()
        with self.lock:
            processes = list(self.processes.values())
        for process in processes:
            self._terminate(process)
        self.executor.shutdown(wait=True, cancel_futures=True)
