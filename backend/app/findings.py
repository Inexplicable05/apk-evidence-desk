from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from .db import connect

RULES_PATH = Path(__file__).with_name("finding_rules.json")
ELIGIBLE_STATIC_STATUSES = {"partial", "completed"}
REVIEW_DISPOSITIONS = {
    "unreviewed",
    "relevant",
    "not_relevant",
    "needs_expert",
    "referred",
}


class FindingNotFoundError(LookupError):
    pass


class FindingReviewError(RuntimeError):
    pass


class FindingRecalculationError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat()


@lru_cache(maxsize=1)
def load_rule_set() -> dict[str, Any]:
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    if not rules.get("version") or not isinstance(rules.get("rules"), list):
        raise RuntimeError("The findings rule set is invalid.")
    return rules


def _nested_value(value: Any, path: str) -> Any:
    current = value
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return object()
        current = current[part]
    return current


def _matches_rule(evidence: dict[str, Any], rule: dict[str, Any]) -> bool:
    match = rule["match"]
    if evidence["category"] != match["category"]:
        return False
    evidence_types = match.get("evidence_types")
    if evidence_types and evidence["evidence_type"] not in evidence_types:
        return False
    claim_labels = match.get("claim_labels")
    if claim_labels and evidence["claim_label"] not in claim_labels:
        return False
    value = evidence["value"]
    if "value_equals" in match and value != match["value_equals"]:
        return False
    for field, expected in match.get("value_fields", {}).items():
        if _nested_value(value, field) != expected:
            return False
    return True


def _value_summary(evidence: dict[str, Any]) -> str:
    value = evidence["value"]
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if value is None:
        return "Not declared"
    if isinstance(value, str):
        return value[:180]
    if isinstance(value, list):
        return ", ".join(str(item) for item in value[:5])[:180]
    if isinstance(value, dict):
        for key in (
            "short_name",
            "label",
            "title",
            "name",
            "value",
            "detail",
        ):
            candidate = value.get(key)
            if candidate is not None:
                return str(candidate)[:180]
    return evidence["display_name"][:180]


def _evidence_fingerprint(rows: list[sqlite3.Row]) -> str:
    hasher = hashlib.sha256()
    for row in sorted(rows, key=lambda item: item["id"]):
        record = {
            "id": row["id"],
            "category": row["category"],
            "evidence_type": row["evidence_type"],
            "value_json": row["value_json"],
            "claim_label": row["claim_label"],
            "source_artifact_id": row["source_artifact_id"],
            "tool_name": row["tool_name"],
            "tool_version": row["tool_version"],
            "artifact_sha256": row["artifact_sha256"],
        }
        hasher.update(
            json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
    return hasher.hexdigest()


def _contribution(
    severity: str,
    confidence_level: str,
    analysis_type: str,
    claim_status: str,
    scoring: dict[str, Any],
) -> int:
    base = scoring["severity_points"][severity]
    confidence = scoring["confidence_percent"][confidence_level]
    analysis_key = (
        "dynamic_observed"
        if analysis_type == "dynamic" and claim_status == "observed"
        else "static_possible"
    )
    analysis = scoring["analysis_percent"][analysis_key]
    weighted = base * confidence * analysis
    return (weighted + 5_000) // 10_000


def calculate_risk(
    findings: list[dict[str, Any]],
    scoring: dict[str, Any],
) -> tuple[str, int, list[str]]:
    points = sum(item["score_contribution"] for item in findings)
    severe_low_confidence = [
        item
        for item in findings
        if item["severity"] in {"high", "critical"}
        and item["confidence"] == "low"
    ]
    observed_critical = any(
        item["analysis_type"] == "dynamic"
        and item["claim_status"] == "observed"
        and item["severity"] == "critical"
        and item["confidence"] == "high"
        for item in findings
    )
    observed_high = any(
        item["analysis_type"] == "dynamic"
        and item["claim_status"] == "observed"
        and item["severity"] in {"high", "critical"}
        and item["confidence"] == "high"
        for item in findings
    )
    high_findings = [
        item
        for item in findings
        if item["severity"] in {"high", "critical"}
    ]
    high_categories = {item["category"] for item in high_findings}
    has_medium_or_higher = any(
        item["severity"] in {"medium", "high", "critical"}
        for item in findings
    )

    if severe_low_confidence:
        risk = "needs_expert_review"
        reason = (
            "A severe finding has low confidence, so an expert decision is "
            "required before assigning a risk level."
        )
    elif observed_critical or (
        observed_high
        and points >= scoring["critical_threshold"]
    ):
        risk = "critical"
        reason = (
            "High-confidence harmful behavior was observed dynamically and "
            "the combined weighted evidence reached the critical threshold."
        )
    elif observed_high or (
        points >= scoring["high_threshold"]
        and len(high_findings) >= 2
        and len(high_categories) >= 2
    ):
        risk = "high"
        reason = (
            "Multiple severe findings from distinct categories support the "
            "high-risk result."
        )
    elif has_medium_or_higher:
        risk = "medium"
        reason = (
            "At least one medium or high-severity concern needs investigation, "
            "but the evidence does not meet the guarded high-risk rule."
        )
    else:
        risk = "low"
        reason = (
            "No configured medium-or-higher risk rule matched the available "
            "evidence."
        )

    explanation = [
        reason,
        (
            f"Weighted total: {points} points from {len(findings)} grouped "
            "finding(s)."
        ),
        (
            "Static capability receives 75% of base weight; dynamically "
            "observed behavior receives full weight."
        ),
        (
            "One rule contributes once even when several evidence records "
            "match, preventing repeated permissions or indicators from "
            "silently dominating the result."
        ),
    ]
    return risk, points, explanation


def _source_summary(row: sqlite3.Row) -> dict[str, Any]:
    evidence = {
        "id": row["id"],
        "category": row["category"],
        "evidence_type": row["evidence_type"],
        "display_name": row["display_name"],
        "value": json.loads(row["value_json"]),
        "claim_label": row["claim_label"],
        "tool_name": row["tool_name"],
        "tool_version": row["tool_version"],
    }
    return {
        "evidence_id": row["id"],
        "display_name": row["display_name"],
        "value_summary": _value_summary(evidence),
        "claim_label": row["claim_label"],
        "tool_name": row["tool_name"],
        "tool_version": row["tool_version"],
        "artifact_id": row["source_artifact_id"],
        "artifact_type": row["artifact_type"],
        "artifact_sha256": row["artifact_sha256"],
    }


def _finding_records(
    evidence_rows: list[sqlite3.Row],
    rule_set: dict[str, Any],
) -> list[dict[str, Any]]:
    evidence = [
        {
            "id": row["id"],
            "category": row["category"],
            "evidence_type": row["evidence_type"],
            "display_name": row["display_name"],
            "value": json.loads(row["value_json"]),
            "claim_label": row["claim_label"],
            "row": row,
        }
        for row in evidence_rows
    ]
    findings = []
    for rule in rule_set["rules"]:
        matched = [item for item in evidence if _matches_rule(item, rule)]
        if not matched:
            continue
        matched_keys = {
            (
                item["category"],
                item["evidence_type"],
                item["display_name"],
            )
            for item in matched
        }
        related = [
            item
            for item in evidence
            if (
                item["category"],
                item["evidence_type"],
                item["display_name"],
            )
            in matched_keys
        ]
        evidence_conflict = False
        for key in matched_keys:
            peers = [
                item
                for item in related
                if (
                    item["category"],
                    item["evidence_type"],
                    item["display_name"],
                )
                == key
            ]
            values = {
                json.dumps(
                    item["value"],
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                )
                for item in peers
            }
            tools = {item["row"]["tool_name"] for item in peers}
            if len(values) > 1 and len(tools) > 1:
                evidence_conflict = True
                break
        confidence = rule["confidence"]
        if evidence_conflict:
            confidence = {
                "high": "medium",
                "medium": "low",
                "low": "low",
            }[confidence]
        source_items = related if evidence_conflict else matched
        findings.append(
            {
                "rule_id": rule["id"],
                "category": rule["category"],
                "title": rule["title"],
                "severity": rule["severity"],
                "confidence": confidence,
                "analysis_type": rule["analysis_type"],
                "claim_status": rule["claim_status"],
                "why_it_matters": rule["why_it_matters"],
                "recommended_next_step": rule["recommended_next_step"],
                "evidence_ids": sorted(
                    {item["id"] for item in source_items}
                ),
                "sources": [
                    _source_summary(item["row"])
                    for item in sorted(
                        source_items,
                        key=lambda value: value["id"],
                    )
                ],
                "evidence_conflict": evidence_conflict,
                "conflict_note": (
                    "Two or more tools recorded different values for the "
                    "same named evidence item. Confidence was reduced."
                    if evidence_conflict
                    else None
                ),
                "score_contribution": _contribution(
                    rule["severity"],
                    confidence,
                    rule["analysis_type"],
                    rule["claim_status"],
                    rule_set["scoring"],
                ),
            }
        )
    return findings


def _eligible_job(
    connection: sqlite3.Connection,
    sample_id: str,
) -> sqlite3.Row | None:
    return connection.execute(
        """
        SELECT id, sample_id, status, partial_reason, created_at
        FROM static_analysis_jobs
        WHERE sample_id = ?
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (sample_id,),
    ).fetchone()


def _evidence_rows(
    connection: sqlite3.Connection,
    job_id: str,
) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT
            e.*,
            a.artifact_type,
            a.sha256 AS artifact_sha256
        FROM static_evidence e
        JOIN analysis_artifacts a ON a.id = e.source_artifact_id
        WHERE e.job_id = ?
        ORDER BY e.category, e.evidence_type, e.id
        """,
        (job_id,),
    ).fetchall()


def ensure_snapshot(
    database_path: Path,
    sample_id: str,
    force: bool = False,
) -> str:
    rule_set = load_rule_set()
    with connect(database_path) as connection:
        sample = connection.execute(
            """
            SELECT s.id, s.static_status, s.case_id
            FROM samples s
            WHERE s.id = ?
            """,
            (sample_id,),
        ).fetchone()
        if sample is None:
            raise FindingRecalculationError("The APK sample was not found.")
        job = _eligible_job(connection, sample_id)
        if (
            job is None
            or job["status"] not in ELIGIBLE_STATIC_STATUSES
            or sample["static_status"] not in ELIGIBLE_STATIC_STATUSES
        ):
            raise FindingRecalculationError(
                "A completed or partial static analysis is required."
            )
        rows = _evidence_rows(connection, job["id"])
        if not rows:
            raise FindingRecalculationError(
                "The static-analysis evidence set is empty."
            )
        fingerprint = _evidence_fingerprint(rows)
        current = connection.execute(
            """
            SELECT id, static_job_id, rule_set_version, evidence_fingerprint
            FROM risk_snapshots
            WHERE sample_id = ? AND is_current = 1
            """,
            (sample_id,),
        ).fetchone()
        if (
            not force
            and current
            and current["static_job_id"] == job["id"]
            and current["rule_set_version"] == rule_set["version"]
            and current["evidence_fingerprint"] == fingerprint
        ):
            return current["id"]

        finding_records = _finding_records(rows, rule_set)
        overall_risk, points, explanation = calculate_risk(
            finding_records, rule_set["scoring"]
        )
        snapshot_id = str(uuid.uuid4())
        timestamp = _now()
        coverage_status = (
            "partial" if job["status"] == "partial" else "complete"
        )
        connection.execute("BEGIN")
        connection.execute(
            """
            UPDATE risk_snapshots
            SET is_current = 0
            WHERE sample_id = ? AND is_current = 1
            """,
            (sample_id,),
        )
        connection.execute(
            """
            INSERT INTO risk_snapshots (
                id, sample_id, static_job_id, rule_set_version,
                evidence_fingerprint, overall_risk, risk_points,
                coverage_status, coverage_note, explanation_json,
                is_current, generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                snapshot_id,
                sample_id,
                job["id"],
                rule_set["version"],
                fingerprint,
                overall_risk,
                points,
                coverage_status,
                job["partial_reason"],
                json.dumps(explanation, ensure_ascii=True),
                timestamp,
            ),
        )
        for finding in finding_records:
            connection.execute(
                """
                INSERT INTO findings (
                    id, snapshot_id, sample_id, rule_id, category, title,
                    severity, confidence, analysis_type, claim_status,
                    why_it_matters, recommended_next_step,
                    evidence_ids_json, source_summary_json,
                    evidence_conflict, conflict_note,
                    score_contribution, created_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    str(uuid.uuid4()),
                    snapshot_id,
                    sample_id,
                    finding["rule_id"],
                    finding["category"],
                    finding["title"],
                    finding["severity"],
                    finding["confidence"],
                    finding["analysis_type"],
                    finding["claim_status"],
                    finding["why_it_matters"],
                    finding["recommended_next_step"],
                    json.dumps(finding["evidence_ids"], ensure_ascii=True),
                    json.dumps(finding["sources"], ensure_ascii=True),
                    int(finding["evidence_conflict"]),
                    finding["conflict_note"],
                    finding["score_contribution"],
                    timestamp,
                ),
            )
        connection.execute(
            """
            INSERT INTO audit_log (occurred_at, action, detail)
            VALUES (?, 'findings_recalculated', ?)
            """,
            (
                timestamp,
                (
                    f"sample={sample_id};snapshot={snapshot_id};"
                    f"rules={rule_set['version']};evidence={fingerprint};"
                    f"risk={overall_risk};points={points}"
                ),
            ),
        )
        connection.commit()
    return snapshot_id


def _review_from_row(row: sqlite3.Row) -> dict[str, Any]:
    if row["review_id"] is None:
        return {
            "disposition": "unreviewed",
            "note": None,
            "reviewed_by": None,
            "reviewed_at": None,
            "updated_at": None,
        }
    return {
        "disposition": row["review_disposition"],
        "note": row["review_note"],
        "reviewed_by": row["reviewed_by"],
        "reviewed_at": row["reviewed_at"],
        "updated_at": row["review_updated_at"],
    }


def _snapshot_response(
    connection: sqlite3.Connection,
    sample_id: str,
) -> dict[str, Any] | None:
    snapshot = connection.execute(
        """
        SELECT *
        FROM risk_snapshots
        WHERE sample_id = ? AND is_current = 1
        """,
        (sample_id,),
    ).fetchone()
    if snapshot is None:
        return None
    rows = connection.execute(
        """
        SELECT
            f.*,
            r.id AS review_id,
            r.disposition AS review_disposition,
            r.note AS review_note,
            r.reviewed_by,
            r.reviewed_at,
            r.updated_at AS review_updated_at
        FROM findings f
        LEFT JOIN finding_reviews r
          ON r.sample_id = f.sample_id
         AND r.rule_id = f.rule_id
         AND r.rule_set_version = ?
         AND r.evidence_fingerprint = ?
        WHERE f.snapshot_id = ?
        ORDER BY
            CASE f.severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                ELSE 3
            END,
            f.category,
            f.title
        """,
        (
            snapshot["rule_set_version"],
            snapshot["evidence_fingerprint"],
            snapshot["id"],
        ),
    ).fetchall()
    findings = [
        {
            "id": row["id"],
            "rule_id": row["rule_id"],
            "category": row["category"],
            "title": row["title"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "analysis_type": row["analysis_type"],
            "claim_status": row["claim_status"],
            "why_it_matters": row["why_it_matters"],
            "recommended_next_step": row["recommended_next_step"],
            "evidence_ids": json.loads(row["evidence_ids_json"]),
            "sources": json.loads(row["source_summary_json"]),
            "evidence_conflict": bool(row["evidence_conflict"]),
            "conflict_note": row["conflict_note"],
            "score_contribution": row["score_contribution"],
            "review": _review_from_row(row),
        }
        for row in rows
    ]
    return {
        "id": snapshot["id"],
        "static_job_id": snapshot["static_job_id"],
        "rule_set_version": snapshot["rule_set_version"],
        "evidence_fingerprint": snapshot["evidence_fingerprint"],
        "overall_risk": snapshot["overall_risk"],
        "risk_points": snapshot["risk_points"],
        "coverage_status": snapshot["coverage_status"],
        "coverage_note": snapshot["coverage_note"],
        "explanation": json.loads(snapshot["explanation_json"]),
        "generated_at": snapshot["generated_at"],
        "findings": findings,
    }


def list_finding_samples(database_path: Path) -> list[dict[str, Any]]:
    rule_version = load_rule_set()["version"]
    with connect(database_path) as connection:
        samples = connection.execute(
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
                c.case_status,
                j.id AS latest_job_id,
                j.status AS latest_job_status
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

    for sample in samples:
        if (
            sample["static_status"] in ELIGIBLE_STATIC_STATUSES
            and sample["latest_job_status"] in ELIGIBLE_STATIC_STATUSES
        ):
            ensure_snapshot(database_path, sample["sample_id"])

    response = []
    with connect(database_path) as connection:
        for sample in samples:
            snapshot = _snapshot_response(connection, sample["sample_id"])
            is_stale = bool(
                snapshot
                and (
                    snapshot["static_job_id"] != sample["latest_job_id"]
                    or snapshot["rule_set_version"] != rule_version
                )
            )
            response.append(
                {
                    "sample_id": sample["sample_id"],
                    "case_id": sample["case_id"],
                    "case_number": sample["case_number"],
                    "case_title": sample["case_title"],
                    "case_status": sample["case_status"],
                    "apk_filename": sample["apk_filename"],
                    "sha256": sample["sha256"],
                    "file_size": sample["file_size"],
                    "static_status": sample["static_status"],
                    "latest_job_status": sample["latest_job_status"],
                    "snapshot_stale": is_stale,
                    "snapshot": snapshot,
                }
            )
    return response


def recalculate_sample(database_path: Path, sample_id: str) -> dict[str, Any]:
    ensure_snapshot(database_path, sample_id, force=True)
    with connect(database_path) as connection:
        connection.execute(
            """
            UPDATE samples
            SET report_status = 'outdated'
            WHERE id = ? AND report_status = 'available'
            """,
            (sample_id,),
        )
        snapshot = _snapshot_response(connection, sample_id)
    if snapshot is None:
        raise FindingRecalculationError(
            "The risk snapshot could not be generated."
        )
    return snapshot


def review_finding(
    database_path: Path,
    finding_id: str,
    disposition: str,
    note: str | None,
) -> dict[str, Any]:
    if disposition not in REVIEW_DISPOSITIONS:
        raise FindingReviewError("The review disposition is not valid.")
    normalized_note = note.strip() if note and note.strip() else None
    timestamp = _now()
    with connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT
                f.id,
                f.sample_id,
                f.rule_id,
                s.rule_set_version,
                s.evidence_fingerprint,
                c.case_status,
                c.officer_name
            FROM findings f
            JOIN risk_snapshots s
              ON s.id = f.snapshot_id AND s.is_current = 1
            JOIN samples sample ON sample.id = f.sample_id
            JOIN cases c ON c.id = sample.case_id
            WHERE f.id = ?
            """,
            (finding_id,),
        ).fetchone()
        if row is None:
            raise FindingNotFoundError(finding_id)
        if row["case_status"] != "active":
            raise FindingReviewError(
                "Archived cases cannot receive new finding reviews."
            )
        review_id = str(uuid.uuid4())
        connection.execute(
            """
            INSERT INTO finding_reviews (
                id, sample_id, rule_id, rule_set_version,
                evidence_fingerprint, disposition, note, reviewed_by,
                reviewed_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (
                sample_id, rule_id, rule_set_version, evidence_fingerprint
            )
            DO UPDATE SET
                disposition = excluded.disposition,
                note = excluded.note,
                reviewed_by = excluded.reviewed_by,
                reviewed_at = excluded.reviewed_at,
                updated_at = excluded.updated_at
            """,
            (
                review_id,
                row["sample_id"],
                row["rule_id"],
                row["rule_set_version"],
                row["evidence_fingerprint"],
                disposition,
                normalized_note,
                row["officer_name"],
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            UPDATE cases
            SET updated_at = ?
            WHERE id = (
                SELECT case_id FROM samples WHERE id = ?
            )
            """,
            (timestamp, row["sample_id"]),
        )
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
            VALUES (?, 'finding_reviewed', ?)
            """,
            (
                timestamp,
                (
                    f"finding={finding_id};sample={row['sample_id']};"
                    f"rule={row['rule_id']};disposition={disposition};"
                    f"reviewer={row['officer_name']}"
                ),
            ),
        )
        updated = connection.execute(
            """
            SELECT
                id AS review_id,
                disposition AS review_disposition,
                note AS review_note,
                reviewed_by,
                reviewed_at,
                updated_at AS review_updated_at
            FROM finding_reviews
            WHERE sample_id = ?
              AND rule_id = ?
              AND rule_set_version = ?
              AND evidence_fingerprint = ?
            """,
            (
                row["sample_id"],
                row["rule_id"],
                row["rule_set_version"],
                row["evidence_fingerprint"],
            ),
        ).fetchone()
    return _review_from_row(updated)
