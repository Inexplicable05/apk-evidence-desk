from __future__ import annotations

import csv
import hashlib
import html
import json
import shutil
import sqlite3
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .config import Settings
from .db import connect
from .findings import list_finding_samples
from .graph import list_graph
from .indicators import list_indicators
from .sandbox import sandbox_environment_snapshot

SNAPSHOT_SCHEMA_VERSION = "1.1.0"
REPORT_FILE_TYPES = {
    "officer_report.pdf": ("officer_pdf", "application/pdf"),
    "technical_report.html": ("technical_html", "text/html; charset=utf-8"),
    "indicators.json": ("indicators_json", "application/json"),
    "indicators.csv": ("indicators_csv", "text/csv; charset=utf-8"),
    "report_snapshot.json": ("snapshot_json", "application/json"),
    "manifest.json": ("manifest_json", "application/json"),
    "evidence_package.zip": ("evidence_package_zip", "application/zip"),
}


class ReportNotFoundError(LookupError):
    pass


class ReportGenerationError(Exception):
    pass


class ReportIntegrityError(Exception):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _case_row(connection: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM cases WHERE id = ?",
        (case_id,),
    ).fetchone()
    if row is None:
        raise ReportNotFoundError(case_id)
    return row


def _selected_samples(
    connection: sqlite3.Connection,
    case_id: str,
    sample_ids: list[str],
) -> list[sqlite3.Row]:
    if not sample_ids or len(sample_ids) != len(set(sample_ids)):
        raise ReportGenerationError(
            "Select at least one APK sample without duplicates."
        )
    placeholders = ",".join("?" for _ in sample_ids)
    rows = connection.execute(
        f"""
        SELECT *
        FROM samples
        WHERE case_id = ? AND id IN ({placeholders})
        ORDER BY created_at, id
        """,
        (case_id, *sample_ids),
    ).fetchall()
    if len(rows) != len(sample_ids):
        raise ReportGenerationError(
            "One or more selected APK samples do not belong to this case."
        )
    return rows


def _latest_static_jobs(
    connection: sqlite3.Connection,
    sample_ids: list[str],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for sample_id in sample_ids:
        row = connection.execute(
            """
            SELECT *
            FROM static_analysis_jobs
            WHERE sample_id = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (sample_id,),
        ).fetchone()
        if row is None:
            continue
        result_json = (
            json.loads(row["result_json"]) if row["result_json"] else None
        )
        result[sample_id] = {
            "id": row["id"],
            "status": row["status"],
            "message": row["message"],
            "error_code": row["error_code"],
            "partial_reason": row["partial_reason"],
            "tool_name": row["tool_name"],
            "tool_version": row["tool_version"],
            "completed_at": row["completed_at"],
            "result": result_json,
        }
    return result


def _latest_dynamic_runs(
    connection: sqlite3.Connection,
    sample_ids: list[str],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for sample_id in sample_ids:
        row = connection.execute(
            """
            SELECT *
            FROM dynamic_runs
            WHERE sample_id = ?
              AND status IN (
                  'completed', 'partial', 'failed', 'cancelled', 'timed_out'
              )
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (sample_id,),
        ).fetchone()
        if row is None:
            continue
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
                SELECT * FROM dynamic_events
                WHERE run_id = ?
                ORDER BY observed_at, id
                """,
                (row["id"],),
            ).fetchall()
        ]
        artifacts = [
            {
                "id": artifact["id"],
                "artifact_type": artifact["artifact_type"],
                "filename": artifact["filename"],
                "mime_type": artifact["mime_type"],
                "sha256": artifact["sha256"],
                "file_size": artifact["file_size"],
                "claim_label": artifact["claim_label"],
                "created_at": artifact["created_at"],
            }
            for artifact in connection.execute(
                """
                SELECT * FROM dynamic_artifacts
                WHERE run_id = ?
                ORDER BY created_at, id
                """,
                (row["id"],),
            ).fetchall()
        ]
        collectors = [
            {
                "name": collector["collector_name"],
                "status": collector["status"],
                "detail": collector["detail"],
            }
            for collector in connection.execute(
                """
                SELECT * FROM dynamic_collectors
                WHERE run_id = ?
                ORDER BY rowid
                """,
                (row["id"],),
            ).fetchall()
        ]
        result[sample_id] = {
            "id": row["id"],
            "status": row["status"],
            "message": row["message"],
            "error_code": row["error_code"],
            "error_message": row["error_message"],
            "package_name": row["package_name"],
            "cleanup_status": row["cleanup_status"],
            "environment": json.loads(row["environment_json"]),
            "summary": (
                json.loads(row["summary_json"]) if row["summary_json"] else None
            ),
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "collectors": collectors,
            "events": events,
            "artifacts": artifacts,
        }
    return result


def _latest_guided_sessions(
    connection: sqlite3.Connection,
    sample_ids: list[str],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for sample_id in sample_ids:
        row = connection.execute(
            """
            SELECT *
            FROM guided_sessions
            WHERE sample_id = ?
              AND status IN (
                  'stopped', 'timed_out', 'emergency_stopped',
                  'partial', 'failed'
              )
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (sample_id,),
        ).fetchone()
        if row is None:
            continue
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
                "input_origin": (
                    "generated synthetic profile"
                    if action["synthetic_value_key"]
                    or action["action_type"] == "synthetic_provision"
                    else "officer control or note"
                ),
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
            {
                "id": artifact["id"],
                "artifact_type": artifact["artifact_type"],
                "filename": artifact["filename"],
                "mime_type": artifact["mime_type"],
                "sha256": artifact["sha256"],
                "file_size": artifact["file_size"],
                "claim_label": artifact["claim_label"],
                "created_at": artifact["created_at"],
            }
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
        profile = json.loads(row["synthetic_profile_json"])
        result[sample_id] = {
            "id": row["id"],
            "status": row["status"],
            "message": row["message"],
            "cleanup_status": row["cleanup_status"],
            "error_code": row["error_code"],
            "error_message": row["error_message"],
            "synthetic_profile_label": profile.get("label"),
            "consented_at": row["consented_at"],
            "summary": (
                json.loads(row["summary_json"]) if row["summary_json"] else None
            ),
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "actions": actions,
            "events": events,
            "artifacts": artifacts,
            "bookmarks": bookmarks,
        }
    return result


def _tool_records(
    connection: sqlite3.Connection,
    sample_ids: list[str],
) -> list[dict[str, Any]]:
    placeholders = ",".join("?" for _ in sample_ids)
    rows = connection.execute(
        f"""
        SELECT DISTINCT
            a.tool_name, a.tool_version, a.artifact_type
        FROM analysis_artifacts a
        JOIN static_analysis_jobs j ON j.id = a.job_id
        WHERE a.sample_id IN ({placeholders})
          AND j.id = (
              SELECT latest.id
              FROM static_analysis_jobs latest
              WHERE latest.sample_id = a.sample_id
              ORDER BY latest.created_at DESC
              LIMIT 1
          )
        ORDER BY a.tool_name, a.tool_version, a.artifact_type
        """,
        sample_ids,
    ).fetchall()
    grouped: dict[tuple[str, str | None], set[str]] = {}
    for row in rows:
        grouped.setdefault(
            (row["tool_name"], row["tool_version"]),
            set(),
        ).add(row["artifact_type"])
    tools = [
        {
            "name": name,
            "version": version,
            "artifacts": sorted(artifact_types),
        }
        for (name, version), artifact_types in grouped.items()
    ]
    tools.append(
        {
            "name": "APK Evidence Desk report service",
            "version": SNAPSHOT_SCHEMA_VERSION,
            "artifacts": [
                "officer_pdf",
                "technical_html",
                "json",
                "csv",
                "zip",
            ],
        }
    )
    tools.append(
        {
            "name": "ReportLab",
            "version": reportlab.Version,
            "artifacts": ["officer_pdf"],
        }
    )
    return tools


def _build_source_snapshot(
    settings: Settings,
    case_id: str,
    sample_ids: list[str],
) -> dict[str, Any]:
    finding_samples = {
        item["sample_id"]: item
        for item in list_finding_samples(settings.database_path)
        if item["case_id"] == case_id and item["sample_id"] in sample_ids
    }
    indicator_workspace = list_indicators(settings.database_path)
    graph_workspace = list_graph(
        settings.database_path,
        case_id=case_id,
    )
    with connect(settings.database_path) as connection:
        case = _case_row(connection, case_id)
        samples = _selected_samples(connection, case_id, sample_ids)
        static_jobs = _latest_static_jobs(connection, sample_ids)
        dynamic_runs = _latest_dynamic_runs(connection, sample_ids)
        guided_sessions = _latest_guided_sessions(connection, sample_ids)
        custody = [
            dict(row)
            for row in connection.execute(
                """
                SELECT
                    id, sample_id, evidence_id, occurred_at,
                    actor, action, detail
                FROM chain_of_custody
                WHERE case_id = ?
                ORDER BY occurred_at, id
                """,
                (case_id,),
            ).fetchall()
        ]
        supporting = [
            {
                "id": row["id"],
                "original_filename": row["original_filename"],
                "sha256": row["sha256"],
                "file_size": row["file_size"],
                "collected_at": row["collected_at"],
                "source_description": row["source_description"],
            }
            for row in connection.execute(
                """
                SELECT *
                FROM supporting_evidence
                WHERE case_id = ?
                ORDER BY collected_at, id
                """,
                (case_id,),
            ).fetchall()
        ]
        tools = _tool_records(connection, sample_ids)

    limitations: list[str] = []
    report_samples: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    next_steps: set[str] = set()
    dynamic_screenshots: list[dict[str, Any]] = []
    dynamic_evidence_available = False
    for sample in samples:
        job = static_jobs.get(sample["id"])
        result = job.get("result") if job else None
        dynamic_run = dynamic_runs.get(sample["id"])
        guided_session = guided_sessions.get(sample["id"])
        runtime_available = bool(
            (
                dynamic_run
                and (dynamic_run["events"] or dynamic_run["artifacts"])
            )
            or (
                guided_session
                and (
                    guided_session["events"]
                    or guided_session["artifacts"]
                    or guided_session["actions"]
                )
            )
        )
        dynamic_evidence_available = (
            dynamic_evidence_available or runtime_available
        )
        finding_sample = finding_samples.get(sample["id"])
        risk = finding_sample.get("snapshot") if finding_sample else None
        if risk:
            for finding in risk["findings"]:
                findings.append(
                    {
                        **finding,
                        "sample_id": sample["id"],
                        "apk_filename": sample["apk_filename"],
                    }
                )
                next_steps.add(finding["recommended_next_step"])
        if sample["static_status"] == "not_started":
            limitations.append(
                f"{sample['apk_filename']}: static analysis was not started."
            )
        elif sample["static_status"] == "failed":
            limitations.append(
                f"{sample['apk_filename']}: static analysis failed."
            )
        elif job and job["partial_reason"]:
            limitations.append(
                f"{sample['apk_filename']}: {job['partial_reason']}"
            )
        if dynamic_run and dynamic_run["status"] == "partial":
            limitations.append(
                f"{sample['apk_filename']}: the latest dynamic run was "
                "partial; only preserved observations are reported."
            )
        elif dynamic_run and dynamic_run["status"] in {
            "failed",
            "cancelled",
            "timed_out",
        }:
            limitations.append(
                f"{sample['apk_filename']}: the latest dynamic run ended "
                f"{dynamic_run['status']}; preserved evidence may be incomplete."
            )
        elif sample["dynamic_status"] == "not_started":
            limitations.append(
                f"{sample['apk_filename']}: no dynamic analysis was performed; "
                "runtime behavior is not reported."
            )
        elif sample["dynamic_status"] in {"partial", "failed"} and not runtime_available:
            limitations.append(
                f"{sample['apk_filename']}: dynamic analysis status is "
                f"{sample['dynamic_status']}; no preserved runtime record is available."
            )
        elif sample["dynamic_status"] == "completed" and not runtime_available:
            limitations.append(
                f"{sample['apk_filename']}: dynamic status is completed, but "
                "no preserved runtime observations are available."
            )
        if dynamic_run:
            network_events = [
                event
                for event in dynamic_run["events"]
                if event["category"] == "network"
            ]
            if network_events:
                limitations.append(
                    f"{sample['apk_filename']}: network capture records visible "
                    "destinations and DNS; encrypted or certificate-pinned "
                    "payload content may remain unavailable."
                )
            for artifact in dynamic_run["artifacts"]:
                if artifact["artifact_type"] == "screenshot":
                    dynamic_screenshots.append(
                        {
                            **artifact,
                            "sample_id": sample["id"],
                            "apk_filename": sample["apk_filename"],
                            "run_id": dynamic_run["id"],
                        }
                    )
        if guided_session:
            if guided_session["status"] in {"partial", "failed", "timed_out"}:
                limitations.append(
                    f"{sample['apk_filename']}: the latest guided session "
                    f"ended {guided_session['status']}; preserved evidence "
                    "may be incomplete."
                )
            limitations.append(
                f"{sample['apk_filename']}: guided inputs came only from the "
                "generated synthetic profile or normalized officer controls."
            )
            for artifact in guided_session["artifacts"]:
                if artifact["artifact_type"] in {
                    "bookmark_screenshot",
                    "final_frame",
                }:
                    dynamic_screenshots.append(
                        {
                            **artifact,
                            "sample_id": sample["id"],
                            "apk_filename": sample["apk_filename"],
                            "guided_session_id": guided_session["id"],
                        }
                    )
        report_samples.append(
            {
                "id": sample["id"],
                "apk_filename": sample["apk_filename"],
                "hashes": {
                    "md5": sample["md5"],
                    "sha1": sample["sha1"],
                    "sha256": sample["sha256"],
                },
                "file_size": sample["file_size"],
                "collected_at": sample["collected_at"],
                "source_modified_at": sample["source_modified_at"],
                "static_analysis": {
                    "status": sample["static_status"],
                    "evidence_label": "Possible capability from static analysis",
                    "job": (
                        {
                            key: value
                            for key, value in job.items()
                            if key != "result"
                        }
                        if job
                        else None
                    ),
                    "identity": result.get("identity") if result else None,
                    "configuration": (
                        result.get("configuration") if result else None
                    ),
                    "signature": result.get("signature") if result else None,
                },
                "dynamic_analysis": {
                    "status": (
                        dynamic_run["status"]
                        if dynamic_run
                        else sample["dynamic_status"]
                    ),
                    "evidence_label": "Observed in sandbox",
                    "evidence_available": runtime_available,
                    "run": dynamic_run,
                    "guided_session": guided_session,
                },
                "risk": risk,
            }
        )

    selected_ids = set(sample_ids)
    indicators = []
    for indicator in indicator_workspace["indicators"]:
        observations = [
            observation
            for observation in indicator["observations"]
            if observation["sample_id"] in selected_ids
            and observation["case_id"] == case_id
        ]
        if not observations:
            continue
        indicators.append(
            {
                "id": indicator["id"],
                "indicator_type": indicator["indicator_type"],
                "display_value": indicator["display_value"],
                "sensitive": indicator["sensitive"],
                "value_fingerprint": indicator["value_fingerprint"],
                "lead_category": indicator["lead_category"],
                "validation_status": indicator["validation_status"],
                "confidence": indicator["confidence"],
                "external_identity_status": indicator[
                    "external_identity_status"
                ],
                "attribution_statement": indicator["attribution_statement"],
                "observations": observations,
                "reviews": [
                    review
                    for review in indicator["reviews"]
                    if review["case_id"] == case_id
                ],
            }
        )

    graph_nodes = {
        node["id"]: node for node in graph_workspace["nodes"]
    }
    selected_sample_node_ids = {
        f"sample:{sample_id}" for sample_id in sample_ids
    }
    correlations = []
    for relationship in graph_workspace["relationships"]:
        if not (
            relationship["relationship_type"] == "same_apk_hash"
            or relationship["relationship_type"].startswith("shared_")
        ):
            continue
        if not {
            relationship["source_node_id"],
            relationship["target_node_id"],
        } & selected_sample_node_ids:
            continue
        source_node = graph_nodes[relationship["source_node_id"]]
        target_node = graph_nodes[relationship["target_node_id"]]
        correlations.append(
            {
                "id": relationship["id"],
                "relationship_type": relationship["relationship_type"],
                "relationship_class": relationship["relationship_class"],
                "confidence": relationship["confidence"],
                "basis": relationship["basis"],
                "source": {
                    "id": source_node["id"],
                    "node_type": source_node["node_type"],
                    "label": source_node["label"],
                    "redacted": source_node["redacted"],
                },
                "target": {
                    "id": target_node["id"],
                    "node_type": target_node["node_type"],
                    "label": target_node["label"],
                    "redacted": target_node["redacted"],
                },
                "source_records": [
                    {
                        "source_kind": item["source_kind"],
                        "source_record_id": item["source_record_id"],
                        "evidence_label": item["evidence_label"],
                        "occurred_at": item["occurred_at"],
                    }
                    for item in relationship["sources"]
                ],
                "reviews": [
                    review
                    for review in relationship["reviews"]
                    if review["case_id"] == case_id
                ],
            }
        )
    if graph_workspace["summary"]["suppressed_count"]:
        limitations.append(
            "Common, invalid, private, placeholder, or third-party "
            "infrastructure correlations were suppressed from the report graph."
        )

    snapshot = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "case": {
            "id": case["id"],
            "case_number": case["case_number"],
            "title": case["title"],
            "officer_name": case["officer_name"],
            "agency_unit": case["agency_unit"],
            "case_status": case["case_status"],
            "source_description": case["source_description"],
            "case_notes": case["case_notes"],
            "legal_authorization": case["legal_authorization"],
            "collection_timezone": case["collection_timezone"],
            "created_at": case["created_at"],
            "updated_at": case["updated_at"],
        },
        "scope": {
            "sample_ids": sample_ids,
            "static_evidence_label": "Possible capability from static analysis",
            "dynamic_evidence_label": "Observed behavior only when preserved",
            "dynamic_evidence_available": dynamic_evidence_available,
        },
        "samples": report_samples,
        "findings": findings,
        "indicators": indicators,
        "correlations": {
            "guardrail": graph_workspace["guardrail"],
            "relationship_count": len(correlations),
            "suppressed_count": graph_workspace["summary"]["suppressed_count"],
            "relationships": correlations,
        },
        "limitations": sorted(set(limitations)),
        "recommended_next_steps": sorted(next_steps),
        "chain_of_custody": custody,
        "supporting_evidence": supporting,
        "tools": tools,
    }
    if dynamic_screenshots:
        snapshot["dynamic_screenshots"] = dynamic_screenshots
    sandbox_environment = sandbox_environment_snapshot(settings.database_path)
    if sandbox_environment is not None:
        snapshot["sandbox_environment"] = sandbox_environment
    return snapshot


def _pdf_styles() -> dict[str, ParagraphStyle]:
    font_directory = Path(reportlab.__file__).parent / "fonts"
    if "ReportVera" not in pdfmetrics.getRegisteredFontNames():
        windows_unicode_font = Path("C:/Windows/Fonts/Nirmala.ttc")
        if windows_unicode_font.is_file():
            pdfmetrics.registerFont(
                TTFont(
                    "ReportVera",
                    str(windows_unicode_font),
                    subfontIndex=0,
                    shapable=True,
                )
            )
            pdfmetrics.registerFont(
                TTFont(
                    "ReportVeraBold",
                    str(windows_unicode_font),
                    subfontIndex=1,
                    shapable=True,
                )
            )
        else:
            pdfmetrics.registerFont(
                TTFont("ReportVera", str(font_directory / "Vera.ttf"))
            )
            pdfmetrics.registerFont(
                TTFont("ReportVeraBold", str(font_directory / "VeraBd.ttf"))
            )
    styles = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontName="ReportVeraBold",
            shaping=1,
            fontSize=20,
            leading=25,
            textColor=colors.HexColor("#155b7b"),
            spaceAfter=8,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            parent=styles["Normal"],
            fontName="ReportVera",
            shaping=1,
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#687780"),
            spaceAfter=12,
        ),
        "heading": ParagraphStyle(
            "ReportHeading",
            parent=styles["Heading2"],
            fontName="ReportVeraBold",
            shaping=1,
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#24323a"),
            spaceBefore=10,
            spaceAfter=6,
        ),
        "normal": ParagraphStyle(
            "ReportNormal",
            parent=styles["Normal"],
            fontName="ReportVera",
            shaping=1,
            fontSize=8.5,
            leading=12,
            textColor=colors.HexColor("#24323a"),
            splitLongWords=True,
            spaceAfter=5,
        ),
        "small": ParagraphStyle(
            "ReportSmall",
            parent=styles["Normal"],
            fontName="ReportVera",
            shaping=1,
            fontSize=7,
            leading=10,
            textColor=colors.HexColor("#687780"),
            splitLongWords=True,
        ),
        "callout": ParagraphStyle(
            "ReportCallout",
            parent=styles["Normal"],
            fontName="ReportVeraBold",
            shaping=1,
            fontSize=8,
            leading=12,
            textColor=colors.HexColor("#155b7b"),
            backColor=colors.HexColor("#edf6f8"),
            borderColor=colors.HexColor("#abd3df"),
            borderWidth=0.5,
            borderPadding=7,
            spaceBefore=4,
            spaceAfter=9,
        ),
    }


def _paragraph(value: Any, style: ParagraphStyle) -> Paragraph:
    text = "Not available" if value is None or value == "" else str(value)
    return Paragraph(xml_escape(text), style)


def _render_pdf(
    path: Path,
    snapshot: dict[str, Any],
    report_id: str,
    version: int,
) -> None:
    styles = _pdf_styles()
    document = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Officer report - {snapshot['case']['case_number']}",
        author=snapshot["case"]["officer_name"],
    )
    story: list[Any] = [
        Paragraph("APK Evidence Desk", styles["title"]),
        Paragraph(
            f"Officer report - version {version}",
            styles["subtitle"],
        ),
        Paragraph(
            "Static results describe possible capability. They do not prove "
            "that an APK performed an action on a device. Technical matches "
            "do not identify a culprit.",
            styles["callout"],
        ),
        Paragraph("Case record", styles["heading"]),
    ]
    case = snapshot["case"]
    case_table = Table(
        [
            [
                _paragraph("Case number", styles["small"]),
                _paragraph(case["case_number"], styles["normal"]),
                _paragraph("Status", styles["small"]),
                _paragraph(case["case_status"].title(), styles["normal"]),
            ],
            [
                _paragraph("Title", styles["small"]),
                _paragraph(case["title"], styles["normal"]),
                _paragraph("Officer", styles["small"]),
                _paragraph(case["officer_name"], styles["normal"]),
            ],
            [
                _paragraph("Agency / unit", styles["small"]),
                _paragraph(case["agency_unit"], styles["normal"]),
                _paragraph("Created", styles["small"]),
                _paragraph(case["created_at"], styles["normal"]),
            ],
        ],
        colWidths=[25 * mm, 58 * mm, 25 * mm, 50 * mm],
        repeatRows=0,
    )
    case_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafb")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7e1e4")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([case_table, Spacer(1, 6)])
    if case["source_description"]:
        story.extend(
            [
                Paragraph("Evidence source", styles["heading"]),
                _paragraph(case["source_description"], styles["normal"]),
            ]
        )

    story.append(Paragraph("APK samples", styles["heading"]))
    for sample in snapshot["samples"]:
        risk = sample["risk"]
        risk_text = (
            f"{risk['overall_risk'].replace('_', ' ').title()} "
            f"({risk['risk_points']} weighted points)"
            if risk
            else "No risk snapshot available"
        )
        sample_table = Table(
            [
                [
                    _paragraph(sample["apk_filename"], styles["normal"]),
                    _paragraph(
                        f"Static: {sample['static_analysis']['status']}",
                        styles["normal"],
                    ),
                    _paragraph(risk_text, styles["normal"]),
                ],
                [
                    _paragraph(
                        f"SHA-256: {sample['hashes']['sha256']}",
                        styles["small"],
                    ),
                    _paragraph(
                        f"Dynamic: {sample['dynamic_analysis']['status']}",
                        styles["small"],
                    ),
                    _paragraph(
                        sample["static_analysis"]["evidence_label"],
                        styles["small"],
                    ),
                ],
            ],
            colWidths=[72 * mm, 42 * mm, 44 * mm],
        )
        sample_table.setStyle(
            TableStyle(
                [
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#d7e1e4")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d7e1e4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#edf6f8")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.extend([sample_table, Spacer(1, 6)])

    story.append(Paragraph("Findings", styles["heading"]))
    if snapshot["findings"]:
        for finding in snapshot["findings"]:
            review = finding["review"]
            story.extend(
                [
                    _paragraph(
                        f"{finding['severity'].upper()} - {finding['title']}",
                        styles["normal"],
                    ),
                    _paragraph(
                        f"{finding['analysis_type'].title()} evidence; "
                        f"{finding['claim_status']} claim; "
                        f"{finding['confidence']} confidence. "
                        f"{finding['why_it_matters']}",
                        styles["small"],
                    ),
                    _paragraph(
                        f"Officer disposition: {review['disposition'].replace('_', ' ')}. "
                        f"Next step: {finding['recommended_next_step']}",
                        styles["small"],
                    ),
                    Spacer(1, 4),
                ]
            )
    else:
        story.append(
            _paragraph(
                "No evidence-linked findings were available for the selected scope.",
                styles["normal"],
            )
        )

    story.append(Paragraph("Investigative leads", styles["heading"]))
    if snapshot["indicators"]:
        rows = [
            [
                _paragraph("Type", styles["small"]),
                _paragraph("Value", styles["small"]),
                _paragraph("Context", styles["small"]),
                _paragraph("Review", styles["small"]),
            ]
        ]
        for indicator in snapshot["indicators"]:
            review = (
                indicator["reviews"][0]["disposition"]
                if indicator["reviews"]
                else "unreviewed"
            )
            rows.append(
                [
                    _paragraph(
                        indicator["indicator_type"].replace("_", " ").title(),
                        styles["small"],
                    ),
                    _paragraph(indicator["display_value"], styles["small"]),
                    _paragraph(
                        indicator["validation_status"].replace("_", " "),
                        styles["small"],
                    ),
                    _paragraph(review.replace("_", " "), styles["small"]),
                ]
            )
        indicator_table = Table(
            rows,
            colWidths=[30 * mm, 66 * mm, 34 * mm, 28 * mm],
            repeatRows=1,
        )
        indicator_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b7b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d7e1e4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(indicator_table)
        story.append(
            _paragraph(
                "Infrastructure and account values are technical leads only. "
                "Subscriber or owner identity requires lawful process.",
                styles["small"],
            )
        )
    else:
        story.append(
            _paragraph(
                "No indicators were available for the selected scope.",
                styles["normal"],
            )
        )

    story.append(Paragraph("Evidence correlations", styles["heading"]))
    correlation_rows = [
        [
            _paragraph("Relationship", styles["small"]),
            _paragraph("Source", styles["small"]),
            _paragraph("Target", styles["small"]),
            _paragraph("Confidence", styles["small"]),
        ]
    ]
    for relationship in snapshot["correlations"]["relationships"]:
        correlation_rows.append(
            [
                _paragraph(
                    relationship["relationship_type"].replace("_", " "),
                    styles["small"],
                ),
                _paragraph(relationship["source"]["label"], styles["small"]),
                _paragraph(relationship["target"]["label"], styles["small"]),
                _paragraph(relationship["confidence"], styles["small"]),
            ]
        )
    if len(correlation_rows) > 1:
        correlation_table = Table(
            correlation_rows,
            colWidths=[46 * mm, 48 * mm, 48 * mm, 20 * mm],
            repeatRows=1,
        )
        correlation_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b7b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.35,
                        colors.HexColor("#d7e1e4"),
                    ),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(correlation_table)
        story.append(
            _paragraph(
                snapshot["correlations"]["guardrail"],
                styles["small"],
            )
        )
    else:
        story.append(
            _paragraph(
                "No cross-sample correlations were available for the "
                "selected scope.",
                styles["normal"],
            )
        )

    story.append(Paragraph("Observed sandbox behavior", styles["heading"]))
    runtime_rows = [
        [
            _paragraph("APK", styles["small"]),
            _paragraph("Category", styles["small"]),
            _paragraph("Observation", styles["small"]),
            _paragraph("Confidence", styles["small"]),
        ]
    ]
    for sample in snapshot["samples"]:
        run = sample["dynamic_analysis"].get("run")
        guided = sample["dynamic_analysis"].get("guided_session")
        runtime_events = [
            *(run["events"] if run else []),
            *(guided["events"] if guided else []),
        ]
        for event in runtime_events:
            detail = ", ".join(
                f"{key}: {value}" for key, value in event["detail"].items()
            )
            runtime_rows.append(
                [
                    _paragraph(sample["apk_filename"], styles["small"]),
                    _paragraph(event["category"].replace("_", " "), styles["small"]),
                    _paragraph(
                        f"{event['event_type'].replace('_', ' ')}. {detail}",
                        styles["small"],
                    ),
                    _paragraph(event["confidence"], styles["small"]),
                ]
            )
    if len(runtime_rows) > 1:
        runtime_table = Table(
            runtime_rows,
            colWidths=[38 * mm, 28 * mm, 72 * mm, 20 * mm],
            repeatRows=1,
        )
        runtime_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b7b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d7e1e4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(runtime_table)
        story.append(
            _paragraph(
                "These records were observed during bounded sandbox execution. "
                "They do not establish who operated or controlled the app.",
                styles["small"],
            )
        )
    else:
        story.append(
            _paragraph(
                "No preserved runtime observations were available for the "
                "selected scope.",
                styles["normal"],
            )
        )

    guided_action_rows = [
        [
            _paragraph("APK", styles["small"]),
            _paragraph("Action", styles["small"]),
            _paragraph("Input origin", styles["small"]),
            _paragraph("Result", styles["small"]),
        ]
    ]
    for sample in snapshot["samples"]:
        guided = sample["dynamic_analysis"].get("guided_session")
        for action in guided["actions"] if guided else []:
            guided_action_rows.append(
                [
                    _paragraph(sample["apk_filename"], styles["small"]),
                    _paragraph(action["action_type"].replace("_", " "), styles["small"]),
                    _paragraph(action["input_origin"], styles["small"]),
                    _paragraph(action["result_status"], styles["small"]),
                ]
            )
    if len(guided_action_rows) > 1:
        story.append(Paragraph("Guided session actions", styles["heading"]))
        action_table = Table(
            guided_action_rows,
            colWidths=[42 * mm, 38 * mm, 50 * mm, 28 * mm],
            repeatRows=1,
        )
        action_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b7b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d7e1e4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(action_table)
        story.append(
            _paragraph(
                "Generated synthetic values are distinguished from officer "
                "controls and notes in the preserved action history.",
                styles["small"],
            )
        )

    story.append(Paragraph("Limitations", styles["heading"]))
    if snapshot["limitations"]:
        for limitation in snapshot["limitations"]:
            story.append(_paragraph(f"- {limitation}", styles["normal"]))
    else:
        story.append(_paragraph("No recorded limitations.", styles["normal"]))

    story.append(Paragraph("Recommended next steps", styles["heading"]))
    if snapshot["recommended_next_steps"]:
        for step in snapshot["recommended_next_steps"]:
            story.append(_paragraph(f"- {step}", styles["normal"]))
    else:
        story.append(
            _paragraph(
                "No automated next steps were available. An investigator "
                "should review the preserved evidence and scope.",
                styles["normal"],
            )
        )

    story.append(Paragraph("Chain of custody", styles["heading"]))
    if snapshot["chain_of_custody"]:
        custody_rows = [
            [
                _paragraph("Time", styles["small"]),
                _paragraph("Actor", styles["small"]),
                _paragraph("Action", styles["small"]),
                _paragraph("Detail", styles["small"]),
            ]
        ]
        for event in snapshot["chain_of_custody"]:
            custody_rows.append(
                [
                    _paragraph(event["occurred_at"], styles["small"]),
                    _paragraph(event["actor"], styles["small"]),
                    _paragraph(event["action"], styles["small"]),
                    _paragraph(event["detail"], styles["small"]),
                ]
            )
        custody_table = Table(
            custody_rows,
            colWidths=[39 * mm, 32 * mm, 39 * mm, 48 * mm],
            repeatRows=1,
        )
        custody_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#155b7b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d7e1e4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(custody_table)
    else:
        story.append(_paragraph("No custody events recorded.", styles["normal"]))

    story.append(Paragraph("Tool record", styles["heading"]))
    for tool in snapshot["tools"]:
        story.append(
            _paragraph(
                f"{tool['name']} {tool['version'] or 'version unavailable'} - "
                f"{', '.join(tool['artifacts'])}",
                styles["small"],
            )
        )
    sandbox_environment = snapshot.get("sandbox_environment")
    if sandbox_environment:
        profile = sandbox_environment.get("selected_profile") or {}
        story.append(Paragraph("Dynamic sandbox environment", styles["heading"]))
        story.append(
            _paragraph(
                "Readiness: "
                f"{sandbox_environment['state'].replace('_', ' ')}; "
                f"profile: {profile.get('avd_name') or 'not selected'}; "
                f"system image: {profile.get('system_image') or 'unavailable'}; "
                f"Android API: {profile.get('android_api') or 'unavailable'}; "
                f"clean reset verified: "
                f"{profile.get('clean_snapshot_verified_at') or 'no'}.",
                styles["small"],
            )
        )

    def page_footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("ReportVera", 6.5)
        canvas.setFillColor(colors.HexColor("#687780"))
        canvas.drawString(
            18 * mm,
            10 * mm,
            f"Report {report_id} | Version {version}",
        )
        canvas.drawRightString(
            192 * mm,
            10 * mm,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    document.build(story, onFirstPage=page_footer, onLaterPages=page_footer)


def _html_value(value: Any) -> str:
    if value is None or value == "":
        return '<span class="unavailable">Not available</span>'
    return html.escape(str(value), quote=True)


def _render_html(
    path: Path,
    snapshot: dict[str, Any],
    report_id: str,
    version: int,
) -> None:
    case = snapshot["case"]
    sample_sections = []
    for sample in snapshot["samples"]:
        identity = sample["static_analysis"]["identity"] or {}
        risk = sample["risk"]
        sample_sections.append(
            f"""
            <section>
              <h2>{_html_value(sample["apk_filename"])}</h2>
              <dl class="facts">
                <div><dt>SHA-256</dt><dd><code>{_html_value(sample["hashes"]["sha256"])}</code></dd></div>
                <div><dt>Static status</dt><dd>{_html_value(sample["static_analysis"]["status"])}</dd></div>
                <div><dt>Dynamic status</dt><dd>{_html_value(sample["dynamic_analysis"]["status"])}</dd></div>
                <div><dt>Package</dt><dd><code>{_html_value(identity.get("package_name"))}</code></dd></div>
                <div><dt>App version</dt><dd>{_html_value(identity.get("version_name"))}</dd></div>
                <div><dt>Risk</dt><dd>{_html_value(risk.get("overall_risk") if risk else None)}</dd></div>
              </dl>
              <p class="label">Possible capability from static analysis</p>
            </section>
            """
        )
    finding_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(item["severity"])}</td>
          <td>{_html_value(item["title"])}</td>
          <td>{_html_value(item["analysis_type"])}</td>
          <td>{_html_value(item["confidence"])}</td>
          <td>{_html_value(item["review"]["disposition"])}</td>
          <td>{_html_value(item["recommended_next_step"])}</td>
        </tr>
        """
        for item in snapshot["findings"]
    )
    indicator_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(item["indicator_type"])}</td>
          <td><code>{_html_value(item["display_value"])}</code></td>
          <td>{_html_value(item["lead_category"])}</td>
          <td>{_html_value(item["validation_status"])}</td>
          <td>{_html_value(item["external_identity_status"])}</td>
        </tr>
        """
        for item in snapshot["indicators"]
    )
    correlation_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(item["relationship_type"])}</td>
          <td>{_html_value(item["source"]["label"])}</td>
          <td>{_html_value(item["target"]["label"])}</td>
          <td>{_html_value(item["confidence"])}</td>
          <td>{_html_value(item["basis"])}</td>
          <td>{_html_value(len(item["source_records"]))}</td>
        </tr>
        """
        for item in snapshot["correlations"]["relationships"]
    )
    runtime_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(sample["apk_filename"])}</td>
          <td>{_html_value(event["category"])}</td>
          <td>{_html_value(event["event_type"])}</td>
          <td><code>{_html_value(json.dumps(event["detail"], sort_keys=True))}</code></td>
          <td>{_html_value(event["confidence"])}</td>
        </tr>
        """
        for sample in snapshot["samples"]
        for event in [
            *(
                sample["dynamic_analysis"]["run"]["events"]
                if sample["dynamic_analysis"]["run"]
                else []
            ),
            *(
                sample["dynamic_analysis"]["guided_session"]["events"]
                if sample["dynamic_analysis"]["guided_session"]
                else []
            ),
        ]
    )
    guided_action_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(sample["apk_filename"])}</td>
          <td>{_html_value(action["occurred_at"])}</td>
          <td>{_html_value(action["action_type"])}</td>
          <td>{_html_value(action["input_origin"])}</td>
          <td>{_html_value(action["result_status"])}</td>
          <td>{_html_value(action["detail"].get("note"))}</td>
        </tr>
        """
        for sample in snapshot["samples"]
        for action in (
            sample["dynamic_analysis"]["guided_session"]["actions"]
            if sample["dynamic_analysis"]["guided_session"]
            else []
        )
    )
    limitation_items = "".join(
        f"<li>{_html_value(item)}</li>" for item in snapshot["limitations"]
    )
    custody_rows = "".join(
        f"""
        <tr>
          <td>{_html_value(item["occurred_at"])}</td>
          <td>{_html_value(item["actor"])}</td>
          <td>{_html_value(item["action"])}</td>
          <td><code>{_html_value(item["detail"])}</code></td>
        </tr>
        """
        for item in snapshot["chain_of_custody"]
    )
    sandbox_environment = snapshot.get("sandbox_environment")
    if sandbox_environment:
        profile = sandbox_environment.get("selected_profile") or {}
        sandbox_section = f"""
        <section>
          <h2>Dynamic sandbox environment</h2>
          <dl class="facts">
            <div><dt>Readiness</dt><dd>{_html_value(sandbox_environment["state"])}</dd></div>
            <div><dt>Installation enabled</dt><dd>{_html_value(sandbox_environment["installation_enabled"])}</dd></div>
            <div><dt>AVD profile</dt><dd>{_html_value(profile.get("avd_name"))}</dd></div>
            <div><dt>System image</dt><dd><code>{_html_value(profile.get("system_image"))}</code></dd></div>
            <div><dt>Android API</dt><dd>{_html_value(profile.get("android_api"))}</dd></div>
            <div><dt>Clean reset verified</dt><dd>{_html_value(profile.get("clean_snapshot_verified_at"))}</dd></div>
          </dl>
        </section>
        """
    else:
        sandbox_section = ""
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Technical report - {_html_value(case["case_number"])}</title>
  <style>
    :root {{ color: #24323a; background: #f8f3f3; font-family: Arial, sans-serif; }}
    body {{ max-width: 1100px; margin: 0 auto; padding: 36px; }}
    header {{ border-bottom: 4px solid #1b6f94; padding-bottom: 18px; }}
    h1 {{ margin: 4px 0; color: #155b7b; font-size: 28px; }}
    h2 {{ margin-top: 26px; font-size: 18px; }}
    .eyebrow, dt, .label {{ color: #687780; font-size: 11px; font-weight: bold; text-transform: uppercase; }}
    .guardrail {{ padding: 14px; background: #edf6f8; border: 1px solid #abd3df; }}
    .facts {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: 1px solid #d7e1e4; }}
    .facts div {{ min-width: 0; padding: 10px; border: 1px solid #d7e1e4; }}
    dd {{ margin: 5px 0 0; overflow-wrap: anywhere; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th {{ color: white; background: #155b7b; text-align: left; }}
    th, td {{ padding: 8px; border: 1px solid #d7e1e4; vertical-align: top; overflow-wrap: anywhere; }}
    code {{ font-family: Consolas, monospace; overflow-wrap: anywhere; }}
    .unavailable {{ color: #687780; font-style: italic; }}
    footer {{ margin-top: 32px; padding-top: 12px; color: #687780; border-top: 1px solid #d7e1e4; font-size: 11px; }}
    @media print {{ body {{ padding: 0; }} section, table {{ break-inside: avoid; }} }}
  </style>
</head>
<body>
  <header>
    <p class="eyebrow">APK Evidence Desk technical report</p>
    <h1>{_html_value(case["case_number"])} - {_html_value(case["title"])}</h1>
    <p>Version {version} | Issued by {_html_value(case["officer_name"])}</p>
  </header>
  <p class="guardrail">Static evidence describes possible capability, not observed runtime behavior. Technical associations do not establish culprit identity. Extracted values are intentionally not hyperlinks.</p>
  <section>
    <h2>Case metadata</h2>
    <dl class="facts">
      <div><dt>Status</dt><dd>{_html_value(case["case_status"])}</dd></div>
      <div><dt>Agency / unit</dt><dd>{_html_value(case["agency_unit"])}</dd></div>
      <div><dt>Collection timezone</dt><dd>{_html_value(case["collection_timezone"])}</dd></div>
      <div><dt>Evidence source</dt><dd>{_html_value(case["source_description"])}</dd></div>
      <div><dt>Legal authority</dt><dd>{_html_value(case["legal_authorization"])}</dd></div>
      <div><dt>Case notes</dt><dd>{_html_value(case["case_notes"])}</dd></div>
    </dl>
  </section>
  {"".join(sample_sections)}
  <section>
    <h2>Evidence-linked findings</h2>
    <table><thead><tr><th>Severity</th><th>Finding</th><th>Analysis</th><th>Confidence</th><th>Review</th><th>Next step</th></tr></thead>
    <tbody>{finding_rows or '<tr><td colspan="6">No findings available.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Indicators and attribution leads</h2>
    <table><thead><tr><th>Type</th><th>Value</th><th>Category</th><th>Context</th><th>Identity records</th></tr></thead>
    <tbody>{indicator_rows or '<tr><td colspan="5">No indicators available.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Evidence correlations</h2>
    <p class="guardrail">{_html_value(snapshot["correlations"]["guardrail"])}</p>
    <table><thead><tr><th>Relationship</th><th>Source</th><th>Target</th><th>Confidence</th><th>Basis</th><th>Sources</th></tr></thead>
    <tbody>{correlation_rows or '<tr><td colspan="6">No cross-sample correlations available.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Observed sandbox behavior</h2>
    <p class="label">Observed in sandbox</p>
    <table><thead><tr><th>APK</th><th>Category</th><th>Observation</th><th>Detail</th><th>Confidence</th></tr></thead>
    <tbody>{runtime_rows or '<tr><td colspan="5">No preserved runtime observations available.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Guided session action history</h2>
    <table><thead><tr><th>APK</th><th>Time</th><th>Action</th><th>Input origin</th><th>Result</th><th>Officer note</th></tr></thead>
    <tbody>{guided_action_rows or '<tr><td colspan="6">No guided session actions available.</td></tr>'}</tbody></table>
  </section>
  <section><h2>Limitations</h2><ul>{limitation_items or "<li>No recorded limitations.</li>"}</ul></section>
  <section>
    <h2>Chain of custody</h2>
    <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
    <tbody>{custody_rows or '<tr><td colspan="4">No custody events recorded.</td></tr>'}</tbody></table>
  </section>
  {sandbox_section}
  <footer>Report ID {_html_value(report_id)}. Verify file hashes against manifest.json inside the evidence package.</footer>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8", newline="\n")


def _safe_csv_value(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


def _write_indicator_csv(
    path: Path,
    indicators: list[dict[str, Any]],
) -> None:
    fields = [
        "indicator_id",
        "type",
        "display_value",
        "sensitive",
        "value_fingerprint",
        "lead_category",
        "validation_status",
        "confidence",
        "case_number",
        "apk_filename",
        "evidence_id",
        "artifact_sha256",
        "tool_name",
        "tool_version",
        "review_disposition",
        "external_identity_status",
    ]
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for indicator in indicators:
            review = (
                indicator["reviews"][0]["disposition"]
                if indicator["reviews"]
                else "unreviewed"
            )
            for observation in indicator["observations"]:
                writer.writerow(
                    {
                        key: _safe_csv_value(value)
                        for key, value in {
                            "indicator_id": indicator["id"],
                            "type": indicator["indicator_type"],
                            "display_value": indicator["display_value"],
                            "sensitive": indicator["sensitive"],
                            "value_fingerprint": indicator[
                                "value_fingerprint"
                            ],
                            "lead_category": indicator["lead_category"],
                            "validation_status": indicator[
                                "validation_status"
                            ],
                            "confidence": indicator["confidence"],
                            "case_number": observation["case_number"],
                            "apk_filename": observation["apk_filename"],
                            "evidence_id": observation["evidence_id"],
                            "artifact_sha256": observation["artifact_sha256"],
                            "tool_name": observation["tool_name"],
                            "tool_version": observation["tool_version"],
                            "review_disposition": review,
                            "external_identity_status": indicator[
                                "external_identity_status"
                            ],
                        }.items()
                    }
                )


def _record_response(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    latest_version: int,
) -> dict[str, Any]:
    files = [
        {
            "id": item["id"],
            "file_type": item["file_type"],
            "filename": item["filename"],
            "local_path": item["evidence_path"],
            "mime_type": item["mime_type"],
            "sha256": item["sha256"],
            "file_size": item["file_size"],
        }
        for item in connection.execute(
            """
            SELECT *
            FROM report_files
            WHERE report_id = ?
            ORDER BY filename
            """,
            (row["id"],),
        ).fetchall()
    ]
    sample_ids = [
        item["sample_id"]
        for item in connection.execute(
            """
            SELECT sample_id
            FROM report_samples
            WHERE report_id = ?
            ORDER BY sample_id
            """,
            (row["id"],),
        ).fetchall()
    ]
    if row["status"] == "failed":
        availability = "failed"
    elif row["status"] == "generating":
        availability = "generating"
    elif row["version"] < latest_version:
        availability = "superseded"
    elif sample_ids:
        placeholders = ",".join("?" for _ in sample_ids)
        statuses = {
            item["report_status"]
            for item in connection.execute(
                f"""
                SELECT report_status
                FROM samples
                WHERE id IN ({placeholders})
                """,
                sample_ids,
            ).fetchall()
        }
        availability = "outdated" if "outdated" in statuses else "available"
    else:
        availability = "available"
    return {
        "id": row["id"],
        "case_id": row["case_id"],
        "version": row["version"],
        "status": row["status"],
        "availability": availability,
        "snapshot_schema_version": row["snapshot_schema_version"],
        "source_fingerprint": row["source_fingerprint"],
        "snapshot_sha256": row["snapshot_sha256"],
        "package_sha256": row["package_sha256"],
        "generated_by": row["generated_by"],
        "error_message": row["error_message"],
        "generated_at": row["generated_at"],
        "completed_at": row["completed_at"],
        "sample_ids": sample_ids,
        "files": files,
    }


def list_report_cases(settings: Settings) -> dict[str, Any]:
    with connect(settings.database_path) as connection:
        case_rows = connection.execute(
            """
            SELECT *
            FROM cases
            ORDER BY updated_at DESC, case_number
            """
        ).fetchall()
        cases = []
        total_versions = 0
        outdated_versions = 0
        for case in case_rows:
            samples = [
                {
                    "sample_id": row["id"],
                    "apk_filename": row["apk_filename"],
                    "sha256": row["sha256"],
                    "static_status": row["static_status"],
                    "dynamic_status": row["dynamic_status"],
                    "report_status": row["report_status"],
                }
                for row in connection.execute(
                    """
                    SELECT *
                    FROM samples
                    WHERE case_id = ?
                    ORDER BY created_at, id
                    """,
                    (case["id"],),
                ).fetchall()
            ]
            report_rows = connection.execute(
                """
                SELECT *
                FROM report_versions
                WHERE case_id = ?
                ORDER BY version DESC
                """,
                (case["id"],),
            ).fetchall()
            latest_version = report_rows[0]["version"] if report_rows else 0
            reports = [
                _record_response(connection, row, latest_version)
                for row in report_rows
            ]
            total_versions += len(reports)
            outdated_versions += sum(
                report["availability"] == "outdated" for report in reports
            )
            evidence_path = Path(case["evidence_path"] or "")
            cases.append(
                {
                    "case_id": case["id"],
                    "case_number": case["case_number"],
                    "case_title": case["title"],
                    "case_status": case["case_status"],
                    "officer_name": case["officer_name"],
                    "evidence_available": evidence_path.is_dir(),
                    "samples": samples,
                    "reports": reports,
                }
            )
    return {
        "cases": cases,
        "summary": {
            "case_count": len(cases),
            "report_version_count": total_versions,
            "outdated_count": outdated_versions,
            "ready_case_count": sum(
                bool(item["samples"]) and item["evidence_available"]
                for item in cases
            ),
        },
    }


def _safe_report_root(settings: Settings, case: sqlite3.Row) -> Path:
    evidence_root = settings.evidence_directory.resolve()
    case_root = Path(case["evidence_path"] or "").resolve()
    if not case_root.is_dir() or not case_root.is_relative_to(evidence_root):
        raise ReportGenerationError(
            "The preserved case evidence directory is unavailable."
        )
    report_root = (case_root / "reports").resolve()
    if not report_root.is_relative_to(evidence_root):
        raise ReportGenerationError("The report output path is not safe.")
    report_root.mkdir(parents=True, exist_ok=True)
    return report_root


def generate_report(
    settings: Settings,
    case_id: str,
    sample_ids: list[str],
) -> dict[str, Any]:
    report_id = str(uuid.uuid4())
    generated_at = _now()
    with connect(settings.database_path) as connection:
        case = _case_row(connection, case_id)
        samples = _selected_samples(connection, case_id, sample_ids)
        connection.execute("BEGIN IMMEDIATE")
        version = int(
            connection.execute(
                """
                SELECT COALESCE(MAX(version), 0) + 1
                FROM report_versions
                WHERE case_id = ?
                """,
                (case_id,),
            ).fetchone()[0]
        )
        connection.execute(
            """
            INSERT INTO report_versions (
                id, case_id, version, status, snapshot_schema_version,
                generated_by, generated_at
            )
            VALUES (?, ?, ?, 'generating', ?, ?, ?)
            """,
            (
                report_id,
                case_id,
                version,
                SNAPSHOT_SCHEMA_VERSION,
                case["officer_name"],
                generated_at,
            ),
        )
        for sample in samples:
            connection.execute(
                """
                INSERT INTO report_samples (report_id, sample_id)
                VALUES (?, ?)
                """,
                (report_id, sample["id"]),
            )
        connection.commit()

    temporary_directory: Path | None = None
    try:
        report_root = _safe_report_root(settings, case)
        temporary_directory = report_root / f".{report_id}.tmp"
        final_directory = report_root / f"v{version:03d}-{report_id[:8]}"
        temporary_directory.mkdir(parents=False, exist_ok=False)
        source_snapshot = _build_source_snapshot(
            settings,
            case_id,
            sample_ids,
        )
        source_fingerprint = _sha256_bytes(
            _canonical_json(source_snapshot)
        )
        snapshot = {
            "report": {
                "id": report_id,
                "version": version,
                "generated_at": generated_at,
                "generated_by": source_snapshot["case"]["officer_name"],
                "source_fingerprint": source_fingerprint,
            },
            **source_snapshot,
        }
        snapshot_bytes = _canonical_json(snapshot)
        snapshot_sha256 = _sha256_bytes(snapshot_bytes)

        pdf_path = temporary_directory / "officer_report.pdf"
        html_path = temporary_directory / "technical_report.html"
        indicators_json_path = temporary_directory / "indicators.json"
        indicators_csv_path = temporary_directory / "indicators.csv"
        snapshot_path = temporary_directory / "report_snapshot.json"
        manifest_path = temporary_directory / "manifest.json"
        package_path = temporary_directory / "evidence_package.zip"

        _render_pdf(pdf_path, snapshot, report_id, version)
        _render_html(html_path, snapshot, report_id, version)
        _write_json(
            indicators_json_path,
            {
                "report_id": report_id,
                "report_version": version,
                "source_fingerprint": source_fingerprint,
                "indicators": snapshot["indicators"],
            },
        )
        _write_indicator_csv(indicators_csv_path, snapshot["indicators"])
        _write_json(snapshot_path, snapshot)

        included_paths = [
            pdf_path,
            html_path,
            indicators_json_path,
            indicators_csv_path,
            snapshot_path,
        ]
        manifest = {
            "manifest_version": "1.0.0",
            "report_id": report_id,
            "report_version": version,
            "case_number": snapshot["case"]["case_number"],
            "generated_at": generated_at,
            "source_fingerprint": source_fingerprint,
            "snapshot_sha256": snapshot_sha256,
            "files": [
                {
                    "filename": path.name,
                    "sha256": _sha256_file(path),
                    "file_size": path.stat().st_size,
                }
                for path in included_paths
            ],
        }
        _write_json(manifest_path, manifest)

        zip_timestamp = datetime.fromisoformat(generated_at).astimezone(UTC)
        zip_date = (
            max(1980, zip_timestamp.year),
            zip_timestamp.month,
            zip_timestamp.day,
            zip_timestamp.hour,
            zip_timestamp.minute,
            min(59, zip_timestamp.second),
        )
        with zipfile.ZipFile(
            package_path,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            for path in [*included_paths, manifest_path]:
                info = zipfile.ZipInfo(path.name, date_time=zip_date)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                archive.writestr(info, path.read_bytes())

        final_directory.parent.mkdir(parents=True, exist_ok=True)
        temporary_directory.rename(final_directory)
        package_sha256 = _sha256_file(
            final_directory / package_path.name
        )
        completed_at = _now()
        all_paths = [
            final_directory / path.name
            for path in [
                *included_paths,
                manifest_path,
                package_path,
            ]
        ]
        with connect(settings.database_path) as connection:
            connection.execute("BEGIN")
            connection.execute(
                """
                UPDATE report_versions
                SET
                    status = 'completed',
                    source_fingerprint = ?,
                    snapshot_json = ?,
                    snapshot_sha256 = ?,
                    output_directory = ?,
                    package_sha256 = ?,
                    completed_at = ?
                WHERE id = ? AND status = 'generating'
                """,
                (
                    source_fingerprint,
                    json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                    snapshot_sha256,
                    str(final_directory),
                    package_sha256,
                    completed_at,
                    report_id,
                ),
            )
            for path in all_paths:
                file_type, mime_type = REPORT_FILE_TYPES[path.name]
                connection.execute(
                    """
                    INSERT INTO report_files (
                        id, report_id, file_type, filename, evidence_path,
                        mime_type, sha256, file_size, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        report_id,
                        file_type,
                        path.name,
                        str(path),
                        mime_type,
                        _sha256_file(path),
                        path.stat().st_size,
                        completed_at,
                    ),
                )
            placeholders = ",".join("?" for _ in sample_ids)
            connection.execute(
                f"""
                UPDATE samples
                SET report_status = 'available'
                WHERE id IN ({placeholders})
                """,
                sample_ids,
            )
            connection.execute(
                """
                INSERT INTO chain_of_custody (
                    case_id, occurred_at, actor, action, detail
                )
                VALUES (?, ?, ?, 'report_issued', ?)
                """,
                (
                    case_id,
                    completed_at,
                    snapshot["case"]["officer_name"],
                    (
                        f"report={report_id};version={version};"
                        f"snapshot_sha256={snapshot_sha256};"
                        f"package_sha256={package_sha256}"
                    ),
                ),
            )
            connection.execute(
                """
                INSERT INTO audit_log (occurred_at, action, detail)
                VALUES (?, 'report_generated', ?)
                """,
                (
                    completed_at,
                    (
                        f"case={case_id};report={report_id};version={version};"
                        f"package_sha256={package_sha256}"
                    ),
                ),
            )
            connection.commit()
    except Exception as error:
        if temporary_directory and temporary_directory.is_dir():
            shutil.rmtree(temporary_directory)
        timestamp = _now()
        with connect(settings.database_path) as connection:
            connection.execute(
                """
                UPDATE report_versions
                SET status = 'failed', error_message = ?, completed_at = ?
                WHERE id = ?
                """,
                (f"{type(error).__name__}: {error}", timestamp, report_id),
            )
            connection.execute(
                """
                INSERT INTO audit_log (occurred_at, action, detail)
                VALUES (?, 'report_generation_failed', ?)
                """,
                (
                    timestamp,
                    (
                        f"case={case_id};report={report_id};"
                        f"error={type(error).__name__}"
                    ),
                ),
            )
        if isinstance(error, (ReportGenerationError, ReportNotFoundError)):
            raise
        raise ReportGenerationError(
            "Report generation failed. The failed version was preserved."
        ) from error

    with connect(settings.database_path) as connection:
        row = connection.execute(
            "SELECT * FROM report_versions WHERE id = ?",
            (report_id,),
        ).fetchone()
        return _record_response(connection, row, version)


def report_file(
    settings: Settings,
    file_id: str,
) -> tuple[Path, str, str]:
    with connect(settings.database_path) as connection:
        row = connection.execute(
            """
            SELECT f.*, r.status
            FROM report_files f
            JOIN report_versions r ON r.id = f.report_id
            WHERE f.id = ?
            """,
            (file_id,),
        ).fetchone()
    if row is None or row["status"] != "completed":
        raise ReportNotFoundError(file_id)
    path = Path(row["evidence_path"]).resolve()
    evidence_root = settings.evidence_directory.resolve()
    if not path.is_file() or not path.is_relative_to(evidence_root):
        raise ReportIntegrityError("The issued report file is unavailable.")
    if _sha256_file(path) != row["sha256"]:
        raise ReportIntegrityError(
            "The issued report file failed SHA-256 verification."
        )
    return path, row["mime_type"], row["filename"]
