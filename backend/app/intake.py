from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable
from zipfile import BadZipFile, ZipFile

from .config import Settings
from .db import connect

ProgressCallback = Callable[[str, int], None]
CancelledCallback = Callable[[], bool]


class IntakeError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        existing_case_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.existing_case_id = existing_case_id


class IntakeCancelled(IntakeError):
    def __init__(self) -> None:
        super().__init__("cancelled", "APK intake was cancelled.")


@dataclass(frozen=True)
class IntakeAttachment:
    path: str
    source_description: str


@dataclass(frozen=True)
class IntakeRequest:
    case_number: str
    title: str
    officer_name: str
    agency_unit: str | None
    source_description: str
    case_notes: str | None
    legal_authorization: str | None
    collection_timezone: str
    apk_path: str
    attachments: tuple[IntakeAttachment, ...] = ()


@dataclass(frozen=True)
class IntakeResult:
    case_id: str
    sample_id: str
    case_number: str
    sha256: str


def _check_cancelled(cancelled: CancelledCallback) -> None:
    if cancelled():
        raise IntakeCancelled()


def _validate_source_file(
    path_value: str,
    *,
    maximum_bytes: int,
    label: str,
) -> tuple[Path, os.stat_result]:
    raw_path = Path(path_value).expanduser()
    try:
        if raw_path.is_symlink():
            raise IntakeError(
                "unsafe_file",
                f"{label} must be a regular local file.",
            )
        path = raw_path.resolve(strict=True)
    except IntakeError:
        raise
    except (OSError, RuntimeError, ValueError) as error:
        raise IntakeError("file_missing", f"{label} no longer exists.") from error
    if not path.is_file():
        raise IntakeError(
            "unsafe_file",
            f"{label} must be a regular local file.",
        )
    try:
        file_stat = path.stat()
    except OSError as error:
        raise IntakeError(
            "file_unreadable", f"{label} could not be read."
        ) from error
    if file_stat.st_size <= 0:
        raise IntakeError("empty_file", f"{label} is empty.")
    if file_stat.st_size > maximum_bytes:
        raise IntakeError("file_too_large", f"{label} exceeds the size limit.")
    return path, file_stat


def _copy_with_hashes(
    source: Path,
    destination: Path,
    *,
    total_bytes: int,
    bytes_before: int,
    progress: ProgressCallback,
    cancelled: CancelledCallback,
) -> dict[str, str]:
    hashers = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
    }
    copied = 0
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        with source.open("rb") as source_file, destination.open("xb") as target:
            while chunk := source_file.read(1024 * 1024):
                _check_cancelled(cancelled)
                target.write(chunk)
                copied += len(chunk)
                for hasher in hashers.values():
                    hasher.update(chunk)
                percent = 10 + int(
                    55 * ((bytes_before + copied) / max(total_bytes, 1))
                )
                progress("copying", min(percent, 65))
            target.flush()
            os.fsync(target.fileno())
    except OSError as error:
        raise IntakeError(
            "copy_failed",
            f"{source.name} could not be preserved in evidence storage.",
        ) from error

    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def _validate_apk(apk_path: Path) -> None:
    try:
        with apk_path.open("rb") as apk_file:
            if apk_file.read(4) not in {
                b"PK\x03\x04",
                b"PK\x05\x06",
                b"PK\x07\x08",
            }:
                raise IntakeError(
                    "invalid_apk",
                    "The selected file is not an APK/ZIP container.",
                )
        with ZipFile(apk_path) as archive:
            names = set(archive.namelist())
            if "AndroidManifest.xml" not in names:
                raise IntakeError(
                    "invalid_apk",
                    "The APK does not contain AndroidManifest.xml.",
                )
            corrupted_entry = archive.testzip()
            if corrupted_entry:
                raise IntakeError(
                    "corrupt_apk",
                    f"The APK contains a corrupt entry: {corrupted_entry}.",
                )
    except BadZipFile as error:
        raise IntakeError(
            "invalid_apk", "The selected file is not a valid APK archive."
        ) from error


def _sha256(path: Path, cancelled: CancelledCallback) -> str:
    hasher = hashlib.sha256()
    try:
        with path.open("rb") as source_file:
            while chunk := source_file.read(1024 * 1024):
                _check_cancelled(cancelled)
                hasher.update(chunk)
    except OSError as error:
        raise IntakeError(
            "verification_failed",
            "The preserved APK could not be verified.",
        ) from error
    return hasher.hexdigest()


def _safe_suffix(path: Path) -> str:
    suffix = path.suffix.lower()
    if len(suffix) <= 12 and suffix.replace(".", "").isalnum():
        return suffix
    return ""


def _ensure_source_unchanged(
    source: Path, original_stat: os.stat_result, label: str
) -> None:
    try:
        current_stat = source.stat()
    except OSError as error:
        raise IntakeError(
            "source_changed", f"{label} changed during preservation."
        ) from error
    if (
        current_stat.st_size != original_stat.st_size
        or current_stat.st_mtime_ns != original_stat.st_mtime_ns
    ):
        raise IntakeError(
            "source_changed", f"{label} changed during preservation."
        )


def recover_stale_intakes(evidence_directory: Path) -> None:
    if not evidence_directory.exists():
        return
    for candidate in evidence_directory.glob(".intake-*"):
        if candidate.is_dir():
            shutil.rmtree(candidate, ignore_errors=True)


def perform_intake(
    settings: Settings,
    request: IntakeRequest,
    *,
    job_id: str,
    progress: ProgressCallback,
    cancelled: CancelledCallback,
) -> IntakeResult:
    progress("validating", 3)
    _check_cancelled(cancelled)

    apk_source, apk_stat = _validate_source_file(
        request.apk_path,
        maximum_bytes=settings.max_apk_bytes,
        label="Selected APK",
    )
    if apk_source.suffix.lower() != ".apk":
        raise IntakeError(
            "invalid_extension", "The selected file must use the .apk extension."
        )

    attachment_sources: list[
        tuple[IntakeAttachment, Path, os.stat_result]
    ] = []
    seen_paths = {str(apk_source).casefold()}
    for index, attachment in enumerate(request.attachments, start=1):
        source, file_stat = _validate_source_file(
            attachment.path,
            maximum_bytes=settings.max_attachment_bytes,
            label=f"Supporting evidence {index}",
        )
        normalized = str(source).casefold()
        if normalized in seen_paths:
            raise IntakeError(
                "duplicate_attachment",
                "The same file cannot be added more than once.",
            )
        seen_paths.add(normalized)
        attachment_sources.append((attachment, source, file_stat))

    total_bytes = apk_stat.st_size + sum(
        file_stat.st_size for _, _, file_stat in attachment_sources
    )
    if total_bytes > settings.max_total_intake_bytes:
        raise IntakeError(
            "intake_too_large",
            "The combined intake exceeds the configured size limit.",
        )
    free_bytes = shutil.disk_usage(settings.evidence_directory).free
    if free_bytes < total_bytes + 64 * 1024 * 1024:
        raise IntakeError(
            "insufficient_space",
            "There is not enough free disk space to preserve this intake.",
        )

    staging = settings.evidence_directory / f".intake-{job_id}"
    case_id = str(uuid.uuid4())
    sample_id = str(uuid.uuid4())
    final_case_directory = settings.evidence_directory / case_id
    copied_bytes = 0

    try:
        staging.mkdir(parents=False, exist_ok=False)
        staged_apk = staging / "original" / "sample.apk"
        apk_hashes = _copy_with_hashes(
            apk_source,
            staged_apk,
            total_bytes=total_bytes,
            bytes_before=0,
            progress=progress,
            cancelled=cancelled,
        )
        _ensure_source_unchanged(apk_source, apk_stat, "Selected APK")
        copied_bytes += apk_stat.st_size

        progress("validating_apk", 68)
        _validate_apk(staged_apk)
        _check_cancelled(cancelled)

        with connect(settings.database_path) as connection:
            duplicate = connection.execute(
                """
                SELECT s.case_id
                FROM samples s
                WHERE s.sha256 = ?
                LIMIT 1
                """,
                (apk_hashes["sha256"],),
            ).fetchone()
        if duplicate:
            raise IntakeError(
                "duplicate_apk",
                "This exact APK already exists in another local case.",
                existing_case_id=duplicate["case_id"],
            )

        attachment_records = []
        for attachment, source, file_stat in attachment_sources:
            evidence_id = str(uuid.uuid4())
            destination = (
                staging
                / "supporting"
                / f"{evidence_id}{_safe_suffix(source)}"
            )
            attachment_hashes = _copy_with_hashes(
                source,
                destination,
                total_bytes=total_bytes,
                bytes_before=copied_bytes,
                progress=progress,
                cancelled=cancelled,
            )
            _ensure_source_unchanged(
                source, file_stat, f"Supporting evidence {source.name}"
            )
            copied_bytes += file_stat.st_size
            attachment_records.append(
                {
                    "id": evidence_id,
                    "source": source,
                    "destination": destination,
                    "sha256": attachment_hashes["sha256"],
                    "size": file_stat.st_size,
                    "description": attachment.source_description,
                }
            )

        progress("verifying", 75)
        preserved_sha256 = _sha256(staged_apk, cancelled)
        if preserved_sha256 != apk_hashes["sha256"]:
            raise IntakeError(
                "hash_mismatch",
                "The preserved APK does not match the selected source file.",
            )
        for record in attachment_records:
            if _sha256(record["destination"], cancelled) != record["sha256"]:
                raise IntakeError(
                    "hash_mismatch",
                    "Preserved supporting evidence failed hash verification.",
                )

        _check_cancelled(cancelled)
        staging.replace(final_case_directory)
        staged_apk = final_case_directory / "original" / "sample.apk"
        collected_at = datetime.now(UTC).isoformat()
        progress("committing", 90)

        try:
            with connect(settings.database_path) as connection:
                connection.execute("BEGIN")
                connection.execute(
                    """
                    INSERT INTO cases (
                        id, case_number, title, officer_name, agency_unit,
                        case_status, evidence_path, created_at, updated_at,
                        archived_at, source_description, case_notes,
                        legal_authorization, collection_timezone
                    )
                    VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, NULL, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        request.case_number.strip(),
                        request.title.strip(),
                        request.officer_name.strip(),
                        request.agency_unit.strip()
                        if request.agency_unit
                        else None,
                        str(final_case_directory),
                        collected_at,
                        collected_at,
                        request.source_description.strip(),
                        request.case_notes.strip() if request.case_notes else None,
                        request.legal_authorization.strip()
                        if request.legal_authorization
                        else None,
                        request.collection_timezone,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO samples (
                        id, case_id, apk_filename, sha256, static_status,
                        dynamic_status, report_status, created_at, md5, sha1,
                        file_size, evidence_path, original_source_path,
                        collected_at, source_modified_at
                    )
                    VALUES (
                        ?, ?, ?, ?, 'not_started', 'not_started',
                        'not_available', ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        sample_id,
                        case_id,
                        apk_source.name,
                        apk_hashes["sha256"],
                        collected_at,
                        apk_hashes["md5"],
                        apk_hashes["sha1"],
                        apk_stat.st_size,
                        str(staged_apk),
                        str(apk_source),
                        collected_at,
                        datetime.fromtimestamp(
                            apk_stat.st_mtime, UTC
                        ).isoformat(),
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO chain_of_custody (
                        case_id, sample_id, occurred_at, actor, action, detail
                    )
                    VALUES (?, ?, ?, ?, 'apk_preserved', ?)
                    """,
                    (
                        case_id,
                        sample_id,
                        collected_at,
                        request.officer_name.strip(),
                        f"sha256={apk_hashes['sha256']}",
                    ),
                )
                for record in attachment_records:
                    final_path = (
                        final_case_directory
                        / record["destination"].relative_to(staging)
                    )
                    connection.execute(
                        """
                        INSERT INTO supporting_evidence (
                            id, case_id, original_filename,
                            original_source_path, evidence_path, sha256,
                            file_size, collected_at, source_description
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record["id"],
                            case_id,
                            record["source"].name,
                            str(record["source"]),
                            str(final_path),
                            record["sha256"],
                            record["size"],
                            collected_at,
                            record["description"].strip(),
                        ),
                    )
                    connection.execute(
                        """
                        INSERT INTO chain_of_custody (
                            case_id, evidence_id, occurred_at, actor,
                            action, detail
                        )
                        VALUES (?, ?, ?, ?, 'supporting_evidence_preserved', ?)
                        """,
                        (
                            case_id,
                            record["id"],
                            collected_at,
                            request.officer_name.strip(),
                            f"sha256={record['sha256']}",
                        ),
                    )
                connection.execute(
                    """
                    INSERT INTO audit_log (occurred_at, action, detail)
                    VALUES (?, 'intake_completed', ?)
                    """,
                    (collected_at, case_id),
                )
                connection.commit()
        except sqlite3.IntegrityError as error:
            if "cases.case_number" in str(error):
                raise IntakeError(
                    "duplicate_case_number",
                    "A case with this case number already exists.",
                ) from error
            raise IntakeError(
                "database_error",
                "The intake could not be committed to the case database.",
            ) from error
        except sqlite3.Error as error:
            raise IntakeError(
                "database_error",
                "The intake could not be committed to the case database.",
            ) from error

        progress("completed", 100)
        return IntakeResult(
            case_id=case_id,
            sample_id=sample_id,
            case_number=request.case_number.strip(),
            sha256=apk_hashes["sha256"],
        )
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(final_case_directory, ignore_errors=True)
        raise


@dataclass
class IntakeJob:
    id: str
    request: IntakeRequest
    status: str = "queued"
    progress: int = 0
    message: str = "Intake is queued."
    result: IntakeResult | None = None
    error_code: str | None = None
    existing_case_id: str | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class IntakeManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.jobs: dict[str, IntakeJob] = {}
        self.lock = threading.Lock()
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="apk-intake"
        )

    def create(self, request: IntakeRequest) -> IntakeJob:
        job = IntakeJob(id=str(uuid.uuid4()), request=request)
        with self.lock:
            self.jobs[job.id] = job
        self.executor.submit(self._run, job)
        return job

    def get(self, job_id: str) -> IntakeJob:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            raise KeyError(job_id)
        return job

    def cancel(self, job_id: str) -> IntakeJob:
        job = self.get(job_id)
        job.cancel_event.set()
        return job

    def _update(self, job: IntakeJob, status: str, progress: int) -> None:
        with self.lock:
            job.status = status
            job.progress = progress
            job.message = status.replace("_", " ").capitalize() + "..."

    def _run(self, job: IntakeJob) -> None:
        try:
            result = perform_intake(
                self.settings,
                job.request,
                job_id=job.id,
                progress=lambda status, progress: self._update(
                    job, status, progress
                ),
                cancelled=job.cancel_event.is_set,
            )
            with self.lock:
                job.result = result
                job.status = "completed"
                job.progress = 100
                job.message = "APK evidence was preserved."
        except IntakeCancelled:
            with self.lock:
                job.status = "cancelled"
                job.message = "APK intake was cancelled."
        except IntakeError as error:
            with self.lock:
                job.status = (
                    "duplicate"
                    if error.code in {"duplicate_apk", "duplicate_case_number"}
                    else "failed"
                )
                job.error_code = error.code
                job.existing_case_id = error.existing_case_id
                job.message = str(error)
        except Exception:
            with self.lock:
                job.status = "failed"
                job.error_code = "unexpected_error"
                job.message = "APK intake failed unexpectedly."

    def shutdown(self) -> None:
        with self.lock:
            jobs = list(self.jobs.values())
        for job in jobs:
            job.cancel_event.set()
        self.executor.shutdown(wait=True, cancel_futures=True)
