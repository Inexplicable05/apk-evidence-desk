from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .db import connect

CaseStatus = Literal["active", "archived"]
AnalysisFilter = Literal[
    "not_started", "in_progress", "needs_review", "completed"
]
AnalysisStepStatus = Literal[
    "not_started", "queued", "running", "partial", "completed", "failed"
]
ReportStatus = Literal["not_available", "available", "outdated", "failed"]


class CaseNotFoundError(LookupError):
    pass


@dataclass(frozen=True)
class CaseQuery:
    query: str | None = None
    case_status: CaseStatus | None = None
    analysis_status: AnalysisFilter | None = None
    page: int = 1
    page_size: int = 50


def _split_statuses(value: str | None) -> list[str]:
    return value.split(",") if value else []


def _aggregate_step_status(statuses: list[str]) -> AnalysisStepStatus:
    if not statuses or all(status == "not_started" for status in statuses):
        return "not_started"
    if any(status == "running" for status in statuses):
        return "running"
    if any(status == "queued" for status in statuses):
        return "queued"
    if any(status == "failed" for status in statuses):
        return "failed"
    if any(status == "partial" for status in statuses):
        return "partial"
    if all(status == "completed" for status in statuses):
        return "completed"
    return "partial"


def _aggregate_report_status(statuses: list[str]) -> ReportStatus:
    if not statuses or all(status == "not_available" for status in statuses):
        return "not_available"
    if any(status == "failed" for status in statuses):
        return "failed"
    if any(status == "outdated" for status in statuses):
        return "outdated"
    if all(status == "available" for status in statuses):
        return "available"
    return "not_available"


def _overall_analysis_status(
    static_status: AnalysisStepStatus,
    dynamic_status: AnalysisStepStatus,
    sample_count: int,
) -> AnalysisFilter:
    if sample_count == 0:
        return "not_started"
    if static_status in {"running", "queued"} or dynamic_status in {
        "running",
        "queued",
    }:
        return "in_progress"
    if static_status in {"failed", "partial"} or dynamic_status in {
        "failed",
        "partial",
    }:
        return "needs_review"
    if static_status == "completed" and dynamic_status in {
        "completed",
        "not_started",
    }:
        return "completed"
    return "not_started"


def _evidence_status(evidence_path: str | None) -> str:
    if not evidence_path:
        return "not_created"
    return "available" if Path(evidence_path).is_dir() else "missing"


def _summary_from_row(row) -> dict:
    sample_count = int(row["sample_count"])
    static_status = _aggregate_step_status(
        _split_statuses(row["static_statuses"])
    )
    dynamic_status = _aggregate_step_status(
        _split_statuses(row["dynamic_statuses"])
    )
    report_status = _aggregate_report_status(
        _split_statuses(row["report_statuses"])
    )
    return {
        "id": row["id"],
        "case_number": row["case_number"],
        "title": row["title"],
        "officer_name": row["officer_name"],
        "agency_unit": row["agency_unit"],
        "case_status": row["case_status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "archived_at": row["archived_at"],
        "sample_count": sample_count,
        "primary_apk_filename": row["primary_apk_filename"],
        "primary_sha256": row["primary_sha256"],
        "static_status": static_status,
        "dynamic_status": dynamic_status,
        "report_status": report_status,
        "overall_analysis_status": _overall_analysis_status(
            static_status, dynamic_status, sample_count
        ),
        "evidence_status": _evidence_status(row["evidence_path"]),
    }


def _base_case_query() -> str:
    return """
        SELECT
            c.id,
            c.case_number,
            c.title,
            c.officer_name,
            c.agency_unit,
            c.case_status,
            c.evidence_path,
            c.created_at,
            c.updated_at,
            c.archived_at,
            COUNT(s.id) AS sample_count,
            MIN(s.apk_filename) AS primary_apk_filename,
            MIN(s.sha256) AS primary_sha256,
            GROUP_CONCAT(s.static_status) AS static_statuses,
            GROUP_CONCAT(s.dynamic_status) AS dynamic_statuses,
            GROUP_CONCAT(s.report_status) AS report_statuses
        FROM cases c
        LEFT JOIN samples s ON s.case_id = c.id
    """


def _query_parts(case_query: CaseQuery) -> tuple[str, list[object]]:
    conditions: list[str] = []
    parameters: list[object] = []

    if case_query.query:
        escaped = (
            case_query.query.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        conditions.append(
            """
            (
                c.case_number LIKE ? ESCAPE '\\'
                OR c.title LIKE ? ESCAPE '\\'
                OR c.officer_name LIKE ? ESCAPE '\\'
                OR COALESCE(c.agency_unit, '') LIKE ? ESCAPE '\\'
                OR s.apk_filename LIKE ? ESCAPE '\\'
                OR s.sha256 LIKE ? ESCAPE '\\'
            )
            """
        )
        parameters.extend([pattern] * 6)

    if case_query.case_status:
        conditions.append("c.case_status = ?")
        parameters.append(case_query.case_status)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return where_clause, parameters


def list_cases(database_path: Path, case_query: CaseQuery) -> tuple[list[dict], int]:
    where_clause, parameters = _query_parts(case_query)
    grouped_query_without_order = (
        _base_case_query()
        + where_clause
        + " GROUP BY c.id "
    )
    grouped_query = (
        grouped_query_without_order
        + " ORDER BY c.updated_at DESC, c.case_number ASC "
    )

    with connect(database_path) as connection:
        if case_query.analysis_status:
            rows = connection.execute(grouped_query, parameters).fetchall()
        else:
            count_row = connection.execute(
                f"SELECT COUNT(*) AS count FROM ({grouped_query_without_order})",
                parameters,
            ).fetchone()
            total = int(count_row["count"])
            offset = (case_query.page - 1) * case_query.page_size
            rows = connection.execute(
                grouped_query + " LIMIT ? OFFSET ?",
                [*parameters, case_query.page_size, offset],
            ).fetchall()
            return [_summary_from_row(row) for row in rows], total

    summaries = [_summary_from_row(row) for row in rows]
    summaries = [
        item
        for item in summaries
        if item["overall_analysis_status"] == case_query.analysis_status
    ]

    total = len(summaries)
    start = (case_query.page - 1) * case_query.page_size
    end = start + case_query.page_size
    return summaries[start:end], total


def case_dashboard_counts(database_path: Path) -> dict[str, int]:
    summaries, _ = list_cases(
        database_path,
        CaseQuery(page=1, page_size=1_000_000),
    )
    return {
        "active": sum(item["case_status"] == "active" for item in summaries),
        "in_progress": sum(
            item["overall_analysis_status"] == "in_progress"
            for item in summaries
        ),
        "needs_review": sum(
            item["overall_analysis_status"] == "needs_review"
            for item in summaries
        ),
        "archived": sum(item["case_status"] == "archived" for item in summaries),
    }


def get_case(database_path: Path, case_id: str) -> dict:
    query = _base_case_query() + " WHERE c.id = ? GROUP BY c.id"
    with connect(database_path) as connection:
        row = connection.execute(query, (case_id,)).fetchone()
        if row is None:
            raise CaseNotFoundError(case_id)

        samples = [
            dict(sample)
            for sample in connection.execute(
                """
                SELECT
                    id, apk_filename, sha256, static_status,
                    dynamic_status, report_status, created_at
                FROM samples
                WHERE case_id = ?
                ORDER BY created_at DESC
                """,
                (case_id,),
            ).fetchall()
        ]

    return {**_summary_from_row(row), "samples": samples}


def set_case_archived(
    database_path: Path, case_id: str, archived: bool
) -> dict:
    from datetime import UTC, datetime

    timestamp = datetime.now(UTC).isoformat()
    with connect(database_path) as connection:
        cursor = connection.execute(
            """
            UPDATE cases
            SET
                case_status = ?,
                archived_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                "archived" if archived else "active",
                timestamp if archived else None,
                timestamp,
                case_id,
            ),
        )
        if cursor.rowcount == 0:
            raise CaseNotFoundError(case_id)
        connection.execute(
            """
            UPDATE samples
            SET report_status = 'outdated'
            WHERE case_id = ? AND report_status = 'available'
            """,
            (case_id,),
        )

    return get_case(database_path, case_id)
