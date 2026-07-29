from __future__ import annotations

import hashlib
import itertools
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from .audit import record_event
from .db import connect
from .indicators import normalize_indicator, synchronize_indicators

GraphSource = Literal["all", "case", "static", "dynamic", "guided"]
GraphConfidence = Literal["all", "low", "medium", "high"]

COMMON_INFRASTRUCTURE_SAMPLE_LIMIT = 5
SUPPRESSED_VALIDATION_STATUSES = {
    "malformed",
    "private",
    "placeholder",
    "third_party_sdk",
}


class GraphRelationshipNotFoundError(LookupError):
    pass


class GraphReviewError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _stable_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()
    return f"{prefix}-{digest[:24]}"


def _safe_json(value: str | None) -> Any:
    if not value:
        return {}
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return {}


def _display_label(value: str) -> str:
    return value.replace("_", " ").strip().title()


class _GraphBuilder:
    def __init__(self, connection: sqlite3.Connection, generated_at: str) -> None:
        self.connection = connection
        self.generated_at = generated_at

    def node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        secondary_label: str | None,
        metadata: dict[str, Any],
        observed_at: str,
        *,
        redacted: bool = False,
    ) -> None:
        self.connection.execute(
            """
            INSERT INTO graph_nodes (
                id, node_type, label, secondary_label, redacted,
                metadata_json, first_observed_at, last_observed_at,
                is_current, generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(id) DO UPDATE SET
                node_type = excluded.node_type,
                label = excluded.label,
                secondary_label = excluded.secondary_label,
                redacted = excluded.redacted,
                metadata_json = excluded.metadata_json,
                last_observed_at = excluded.last_observed_at,
                is_current = 1,
                generated_at = excluded.generated_at
            """,
            (
                node_id,
                node_type,
                label,
                secondary_label,
                int(redacted),
                json.dumps(metadata, sort_keys=True),
                observed_at,
                observed_at,
                self.generated_at,
            ),
        )

    def relationship(
        self,
        source_node_id: str,
        target_node_id: str,
        relationship_type: str,
        relationship_class: str,
        confidence: str,
        basis: str,
        observed_at: str,
        *,
        suppressed: bool = False,
        suppression_reason: str | None = None,
        identity_key: str | None = None,
    ) -> str:
        relationship_id = _stable_id(
            "rel",
            source_node_id,
            target_node_id,
            relationship_type,
            identity_key or basis,
        )
        self.connection.execute(
            """
            INSERT INTO graph_relationships (
                id, source_node_id, target_node_id, relationship_type,
                relationship_class, confidence, basis, suppressed,
                suppression_reason, first_observed_at, last_observed_at,
                is_current, generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(id) DO UPDATE SET
                relationship_class = excluded.relationship_class,
                confidence = excluded.confidence,
                basis = excluded.basis,
                suppressed = excluded.suppressed,
                suppression_reason = excluded.suppression_reason,
                last_observed_at = excluded.last_observed_at,
                is_current = 1,
                generated_at = excluded.generated_at
            """,
            (
                relationship_id,
                source_node_id,
                target_node_id,
                relationship_type,
                relationship_class,
                confidence,
                basis,
                int(suppressed),
                suppression_reason,
                observed_at,
                observed_at,
                self.generated_at,
            ),
        )
        return relationship_id

    def source(
        self,
        relationship_id: str,
        source_kind: str,
        source_record_id: str,
        evidence_label: str,
        occurred_at: str,
        detail: dict[str, Any],
        *,
        artifact_id: str | None = None,
        local_path: str | None = None,
    ) -> None:
        source_id = _stable_id(
            "src",
            relationship_id,
            source_kind,
            source_record_id,
        )
        self.connection.execute(
            """
            INSERT INTO graph_relationship_sources (
                id, relationship_id, source_kind, source_record_id,
                evidence_label, artifact_id, local_path, occurred_at,
                detail_json, is_current
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(relationship_id, source_kind, source_record_id)
            DO UPDATE SET
                evidence_label = excluded.evidence_label,
                artifact_id = excluded.artifact_id,
                local_path = excluded.local_path,
                occurred_at = excluded.occurred_at,
                detail_json = excluded.detail_json,
                is_current = 1
            """,
            (
                source_id,
                relationship_id,
                source_kind,
                source_record_id,
                evidence_label,
                artifact_id,
                local_path,
                occurred_at,
                json.dumps(detail, sort_keys=True),
            ),
        )


def _latest_static_evidence(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT
            e.*, a.artifact_type, a.evidence_path AS artifact_path,
            a.sha256 AS artifact_sha256, s.case_id, s.apk_filename,
            c.case_number, c.case_status
        FROM static_evidence e
        JOIN static_analysis_jobs j ON j.id = e.job_id
        JOIN analysis_artifacts a ON a.id = e.source_artifact_id
        JOIN samples s ON s.id = e.sample_id
        JOIN cases c ON c.id = s.case_id
        WHERE j.id = (
            SELECT latest.id
            FROM static_analysis_jobs latest
            WHERE latest.sample_id = e.sample_id
                AND latest.status IN ('completed', 'partial')
            ORDER BY latest.created_at DESC, latest.id DESC
            LIMIT 1
        )
        ORDER BY e.created_at, e.id
        """
    ).fetchall()


def _package_value(value_json: str) -> str | None:
    value = _safe_json(value_json)
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, dict):
        for key in ("package_name", "value", "package"):
            item = value.get(key)
            if isinstance(item, str) and item.strip():
                return item.strip()
    return None


def _runtime_indicator(detail: dict[str, Any]) -> tuple[str, str] | None:
    candidates = (
        ("query", "Domain"),
        ("domain", "Domain"),
        ("host", "Domain"),
        ("destination", "IP address"),
        ("ip_address", "IP address"),
        ("url", "URL"),
        ("account", "Account"),
        ("payment_id", "Payment ID"),
    )
    for key, indicator_type in candidates:
        value = detail.get(key)
        if isinstance(value, str) and value.strip():
            return indicator_type, value.strip()
    return None


def synchronize_graph(database_path: Path) -> dict[str, int]:
    synchronize_indicators(database_path)
    generated_at = _now()
    with connect(database_path) as connection:
        connection.execute("UPDATE graph_nodes SET is_current = 0")
        connection.execute("UPDATE graph_relationships SET is_current = 0")
        connection.execute(
            "UPDATE graph_relationship_sources SET is_current = 0"
        )
        builder = _GraphBuilder(connection, generated_at)
        cases = connection.execute(
            """
            SELECT id, case_number, title, case_status, created_at, updated_at
            FROM cases
            ORDER BY case_number
            """
        ).fetchall()
        samples = connection.execute(
            """
            SELECT s.*, c.case_number, c.case_status
            FROM samples s
            JOIN cases c ON c.id = s.case_id
            ORDER BY s.created_at, s.id
            """
        ).fetchall()
        case_by_id = {row["id"]: row for row in cases}
        sample_by_id = {row["id"]: row for row in samples}

        hash_samples: dict[str, list[str]] = {}
        package_samples: dict[str, list[str]] = {}
        package_sources: dict[str, dict[str, list[dict[str, Any]]]] = {}
        indicator_samples: dict[str, set[str]] = {}
        indicator_metadata: dict[str, dict[str, Any]] = {}
        indicator_sources: dict[str, dict[str, list[dict[str, Any]]]] = {}

        for case in cases:
            builder.node(
                f"case:{case['id']}",
                "case",
                case["case_number"],
                case["title"],
                {
                    "case_id": case["id"],
                    "case_number": case["case_number"],
                    "case_status": case["case_status"],
                    "route": f"/cases/{case['id']}",
                },
                case["created_at"],
            )

        for sample in samples:
            case = case_by_id[sample["case_id"]]
            sample_node_id = f"sample:{sample['id']}"
            builder.node(
                sample_node_id,
                "sample",
                sample["apk_filename"],
                case["case_number"],
                {
                    "sample_id": sample["id"],
                    "case_id": sample["case_id"],
                    "case_number": case["case_number"],
                    "case_status": case["case_status"],
                    "sha256": sample["sha256"],
                    "route": f"/static-analysis/{sample['id']}",
                },
                sample["created_at"],
            )
            relationship_id = builder.relationship(
                f"case:{sample['case_id']}",
                sample_node_id,
                "contains_sample",
                "observed",
                "high",
                "Preserved case-to-APK record",
                sample["created_at"],
            )
            builder.source(
                relationship_id,
                "sample_record",
                sample["id"],
                "Preserved APK intake record",
                sample["created_at"],
                {
                    "case_id": sample["case_id"],
                    "sample_id": sample["id"],
                    "case_number": case["case_number"],
                },
            )
            normalized_hash = sample["sha256"].casefold()
            hash_node_id = f"hash:sha256:{normalized_hash}"
            builder.node(
                hash_node_id,
                "hash",
                f"{normalized_hash[:16]}...",
                "SHA-256",
                {"sha256": normalized_hash},
                sample["created_at"],
            )
            relationship_id = builder.relationship(
                sample_node_id,
                hash_node_id,
                "has_hash",
                "observed",
                "high",
                "Cryptographic hash calculated at intake",
                sample["created_at"],
            )
            builder.source(
                relationship_id,
                "sample_record",
                sample["id"],
                "SHA-256 intake record",
                sample["created_at"],
                {
                    "case_id": sample["case_id"],
                    "sample_id": sample["id"],
                    "algorithm": "SHA-256",
                },
            )
            hash_samples.setdefault(normalized_hash, []).append(sample["id"])

        static_evidence = _latest_static_evidence(connection)
        evidence_rows = {row["id"]: row for row in static_evidence}
        for row in static_evidence:
            evidence_node_id = f"evidence:static:{row['id']}"
            builder.node(
                evidence_node_id,
                "evidence",
                row["display_name"],
                row["claim_label"],
                {
                    "evidence_id": row["id"],
                    "source_kind": "static",
                    "sample_id": row["sample_id"],
                    "case_id": row["case_id"],
                    "case_number": row["case_number"],
                    "case_status": row["case_status"],
                    "artifact_id": row["source_artifact_id"],
                    "artifact_type": row["artifact_type"],
                    "route": f"/static-analysis/{row['sample_id']}",
                },
                row["created_at"],
            )
            relationship_id = builder.relationship(
                f"sample:{row['sample_id']}",
                evidence_node_id,
                "contains_static_evidence",
                "observed",
                "high",
                row["claim_label"],
                row["created_at"],
            )
            source_detail = {
                "case_id": row["case_id"],
                "sample_id": row["sample_id"],
                "evidence_id": row["id"],
                "tool_name": row["tool_name"],
                "tool_version": row["tool_version"],
                "artifact_sha256": row["artifact_sha256"],
            }
            builder.source(
                relationship_id,
                "static_evidence",
                row["id"],
                row["display_name"],
                row["created_at"],
                source_detail,
                artifact_id=row["source_artifact_id"],
                local_path=row["artifact_path"],
            )
            if (
                row["category"] == "identity"
                and row["evidence_type"] == "package_name"
            ):
                package = _package_value(row["value_json"])
                if package:
                    normalized_package = package.casefold()
                    package_node_id = (
                        f"package:{hashlib.sha256(normalized_package.encode()).hexdigest()[:24]}"
                    )
                    builder.node(
                        package_node_id,
                        "package",
                        package,
                        "Android package",
                        {"package_name": normalized_package},
                        row["created_at"],
                    )
                    package_relationship = builder.relationship(
                        evidence_node_id,
                        package_node_id,
                        "declares_package",
                        "observed",
                        "high",
                        "Package name extracted from AndroidManifest.xml",
                        row["created_at"],
                    )
                    source_item = {
                        "kind": "static_evidence",
                        "record_id": row["id"],
                        "label": row["display_name"],
                        "occurred_at": row["created_at"],
                        "detail": source_detail,
                        "artifact_id": row["source_artifact_id"],
                        "local_path": row["artifact_path"],
                    }
                    builder.source(
                        package_relationship,
                        source_item["kind"],
                        source_item["record_id"],
                        source_item["label"],
                        source_item["occurred_at"],
                        source_item["detail"],
                        artifact_id=source_item["artifact_id"],
                        local_path=source_item["local_path"],
                    )
                    package_samples.setdefault(normalized_package, []).append(
                        row["sample_id"]
                    )
                    package_sources.setdefault(normalized_package, {}).setdefault(
                        row["sample_id"], []
                    ).append(source_item)

        entities = connection.execute(
            """
            SELECT * FROM indicator_entities
            WHERE EXISTS (
                SELECT 1 FROM indicator_observations o
                WHERE o.indicator_id = indicator_entities.id
                    AND o.is_current = 1
            )
            """
        ).fetchall()
        for entity in entities:
            node_type = (
                "certificate"
                if entity["indicator_type"] == "certificate"
                else "indicator"
            )
            builder.node(
                f"indicator:{entity['id']}",
                node_type,
                (
                    f"[redacted {entity['indicator_type'].replace('_', ' ')}]"
                    if entity["sensitive"]
                    else entity["display_value"]
                ),
                _display_label(entity["indicator_type"]),
                {
                    "indicator_id": entity["id"],
                    "indicator_type": entity["indicator_type"],
                    "lead_category": entity["lead_category"],
                    "validation_status": entity["validation_status"],
                    "confidence": entity["confidence"],
                    "sensitive": bool(entity["sensitive"]),
                    "route": "/indicators",
                },
                entity["first_observed_at"],
                redacted=bool(entity["sensitive"]),
            )
            indicator_metadata[entity["id"]] = {
                "indicator_type": entity["indicator_type"],
                "lead_category": entity["lead_category"],
                "validation_status": entity["validation_status"],
                "confidence": entity["confidence"],
            }

        observations = connection.execute(
            """
            SELECT
                o.*, a.evidence_path AS artifact_path,
                a.sha256 AS artifact_sha256, c.case_number, c.case_status
            FROM indicator_observations o
            JOIN analysis_artifacts a ON a.id = o.source_artifact_id
            JOIN cases c ON c.id = o.case_id
            WHERE o.is_current = 1
            ORDER BY o.observed_at, o.id
            """
        ).fetchall()
        for row in observations:
            evidence_node_id = f"evidence:static:{row['evidence_id']}"
            indicator_node_id = f"indicator:{row['indicator_id']}"
            relationship_id = builder.relationship(
                evidence_node_id,
                indicator_node_id,
                "identifies_indicator",
                "observed",
                indicator_metadata[row["indicator_id"]]["confidence"],
                "Normalized value from preserved static evidence",
                row["observed_at"],
            )
            source_item = {
                "kind": "static_evidence",
                "record_id": row["evidence_id"],
                "label": row["claim_label"],
                "occurred_at": row["observed_at"],
                "detail": {
                    "case_id": row["case_id"],
                    "sample_id": row["sample_id"],
                    "evidence_id": row["evidence_id"],
                    "source_paths": _safe_json(row["source_paths_json"]),
                    "artifact_sha256": row["artifact_sha256"],
                },
                "artifact_id": row["source_artifact_id"],
                "local_path": row["artifact_path"],
            }
            builder.source(
                relationship_id,
                source_item["kind"],
                source_item["record_id"],
                source_item["label"],
                source_item["occurred_at"],
                source_item["detail"],
                artifact_id=source_item["artifact_id"],
                local_path=source_item["local_path"],
            )
            indicator_samples.setdefault(row["indicator_id"], set()).add(
                row["sample_id"]
            )
            indicator_sources.setdefault(row["indicator_id"], {}).setdefault(
                row["sample_id"], []
            ).append(source_item)

        findings = connection.execute(
            """
            SELECT f.*, r.generated_at, c.case_id, cases.case_number,
                cases.case_status
            FROM findings f
            JOIN risk_snapshots r ON r.id = f.snapshot_id
            JOIN samples c ON c.id = f.sample_id
            JOIN cases ON cases.id = c.case_id
            WHERE r.is_current = 1
            ORDER BY f.created_at, f.id
            """
        ).fetchall()
        for finding in findings:
            finding_node_id = f"finding:{finding['id']}"
            builder.node(
                finding_node_id,
                "finding",
                finding["title"],
                f"{finding['severity'].title()} severity",
                {
                    "finding_id": finding["id"],
                    "sample_id": finding["sample_id"],
                    "case_id": finding["case_id"],
                    "case_number": finding["case_number"],
                    "case_status": finding["case_status"],
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                    "route": f"/findings/{finding['sample_id']}",
                },
                finding["created_at"],
            )
            relationship_id = builder.relationship(
                f"sample:{finding['sample_id']}",
                finding_node_id,
                "has_finding",
                "inferred",
                finding["confidence"],
                f"Finding generated by rule {finding['rule_id']}",
                finding["created_at"],
            )
            builder.source(
                relationship_id,
                "finding_rule",
                finding["id"],
                finding["title"],
                finding["created_at"],
                {
                    "case_id": finding["case_id"],
                    "sample_id": finding["sample_id"],
                    "finding_id": finding["id"],
                    "rule_id": finding["rule_id"],
                },
            )
            finding_evidence_ids = _safe_json(finding["evidence_ids_json"])
            if not isinstance(finding_evidence_ids, list):
                finding_evidence_ids = []
            for evidence_id in finding_evidence_ids:
                evidence = evidence_rows.get(evidence_id)
                if evidence is None:
                    continue
                support_id = builder.relationship(
                    finding_node_id,
                    f"evidence:static:{evidence_id}",
                    "supported_by",
                    "observed",
                    finding["confidence"],
                    "Exact evidence ID recorded by the finding rule",
                    finding["created_at"],
                )
                builder.source(
                    support_id,
                    "static_evidence",
                    evidence_id,
                    evidence["display_name"],
                    evidence["created_at"],
                    {
                        "case_id": evidence["case_id"],
                        "sample_id": evidence["sample_id"],
                        "evidence_id": evidence_id,
                        "finding_id": finding["id"],
                    },
                    artifact_id=evidence["source_artifact_id"],
                    local_path=evidence["artifact_path"],
                )

        runtime_queries = (
            (
                "dynamic",
                """
                SELECT e.*, r.sample_id, s.case_id, c.case_number, c.case_status
                FROM dynamic_events e
                JOIN dynamic_runs r ON r.id = e.run_id
                JOIN samples s ON s.id = r.sample_id
                JOIN cases c ON c.id = s.case_id
                WHERE r.status IN (
                    'completed', 'partial', 'failed', 'cancelled', 'timed_out'
                )
                """,
                "run_id",
            ),
            (
                "guided",
                """
                SELECT e.*, g.sample_id, s.case_id, c.case_number, c.case_status
                FROM guided_events e
                JOIN guided_sessions g ON g.id = e.session_id
                JOIN samples s ON s.id = g.sample_id
                JOIN cases c ON c.id = s.case_id
                WHERE g.status IN (
                    'stopped', 'partial', 'failed',
                    'emergency_stopped', 'timed_out'
                )
                """,
                "session_id",
            ),
        )
        for source_family, query, parent_key in runtime_queries:
            for event in connection.execute(query).fetchall():
                event_node_id = f"evidence:{source_family}:{event['id']}"
                builder.node(
                    event_node_id,
                    "evidence",
                    _display_label(event["event_type"]),
                    event["claim_label"],
                    {
                        "evidence_id": event["id"],
                        "source_kind": source_family,
                        "sample_id": event["sample_id"],
                        "case_id": event["case_id"],
                        "case_number": event["case_number"],
                        "case_status": event["case_status"],
                        "event_type": event["event_type"],
                        "category": event["category"],
                        "route": (
                            f"/sandbox/runs/{event['sample_id']}"
                            if source_family == "dynamic"
                            else f"/guided-run/{event['sample_id']}"
                        ),
                    },
                    event["observed_at"],
                )
                relationship_id = builder.relationship(
                    f"sample:{event['sample_id']}",
                    event_node_id,
                    f"contains_{source_family}_observation",
                    "observed",
                    event["confidence"],
                    event["claim_label"],
                    event["observed_at"],
                )
                source_kind = f"{source_family}_event"
                safe_detail = {
                    "case_id": event["case_id"],
                    "sample_id": event["sample_id"],
                    "event_type": event["event_type"],
                    "category": event["category"],
                    "collector": event["source"],
                    parent_key: event[parent_key],
                }
                builder.source(
                    relationship_id,
                    source_kind,
                    event["id"],
                    _display_label(event["event_type"]),
                    event["observed_at"],
                    safe_detail,
                )
                detail = _safe_json(event["detail_json"])
                indicator_candidate = (
                    _runtime_indicator(detail) if isinstance(detail, dict) else None
                )
                if indicator_candidate:
                    raw_type, raw_value = indicator_candidate
                    normalized = normalize_indicator(raw_type, raw_value)
                    canonical = hashlib.sha256(
                        (
                            f"{normalized.indicator_type}\0"
                            f"{normalized.normalized_value}"
                        ).encode("utf-8")
                    ).hexdigest()
                    indicator_id = f"ioc-{canonical[:24]}"
                    indicator_node_id = f"indicator:{indicator_id}"
                    indicator_route = (
                        "/indicators"
                        if indicator_id in indicator_metadata
                        else (
                            f"/sandbox/runs/{event['sample_id']}"
                            if source_family == "dynamic"
                            else f"/guided-run/{event['sample_id']}"
                        )
                    )
                    builder.node(
                        indicator_node_id,
                        "indicator",
                        (
                            f"[redacted {normalized.indicator_type.replace('_', ' ')}]"
                            if normalized.sensitive
                            else normalized.display_value
                        ),
                        _display_label(normalized.indicator_type),
                        {
                            "indicator_id": indicator_id,
                            "indicator_type": normalized.indicator_type,
                            "lead_category": normalized.lead_category,
                            "validation_status": normalized.validation_status,
                            "confidence": normalized.confidence,
                            "sensitive": normalized.sensitive,
                            "route": indicator_route,
                        },
                        event["observed_at"],
                        redacted=normalized.sensitive,
                    )
                    indicator_metadata[indicator_id] = {
                        "indicator_type": normalized.indicator_type,
                        "lead_category": normalized.lead_category,
                        "validation_status": normalized.validation_status,
                        "confidence": normalized.confidence,
                    }
                    indicator_relation = builder.relationship(
                        event_node_id,
                        indicator_node_id,
                        "identifies_runtime_indicator",
                        "observed",
                        normalized.confidence,
                        "Normalized value observed during sandbox execution",
                        event["observed_at"],
                    )
                    source_item = {
                        "kind": source_kind,
                        "record_id": event["id"],
                        "label": _display_label(event["event_type"]),
                        "occurred_at": event["observed_at"],
                        "detail": safe_detail,
                        "artifact_id": None,
                        "local_path": None,
                    }
                    builder.source(
                        indicator_relation,
                        source_kind,
                        event["id"],
                        source_item["label"],
                        event["observed_at"],
                        safe_detail,
                    )
                    indicator_samples.setdefault(indicator_id, set()).add(
                        event["sample_id"]
                    )
                    indicator_sources.setdefault(indicator_id, {}).setdefault(
                        event["sample_id"], []
                    ).append(source_item)

        artifact_queries = (
            (
                "dynamic",
                """
                SELECT a.*, r.sample_id, s.case_id, c.case_number, c.case_status
                FROM dynamic_artifacts a
                JOIN dynamic_runs r ON r.id = a.run_id
                JOIN samples s ON s.id = r.sample_id
                JOIN cases c ON c.id = s.case_id
                """,
                "run_id",
            ),
            (
                "guided",
                """
                SELECT a.*, g.sample_id, s.case_id, c.case_number, c.case_status
                FROM guided_artifacts a
                JOIN guided_sessions g ON g.id = a.session_id
                JOIN samples s ON s.id = g.sample_id
                JOIN cases c ON c.id = s.case_id
                """,
                "session_id",
            ),
        )
        for source_family, query, parent_key in artifact_queries:
            for artifact in connection.execute(query).fetchall():
                artifact_node_id = (
                    f"evidence:{source_family}-artifact:{artifact['id']}"
                )
                builder.node(
                    artifact_node_id,
                    "evidence",
                    artifact["filename"],
                    artifact["claim_label"],
                    {
                        "evidence_id": artifact["id"],
                        "source_kind": source_family,
                        "sample_id": artifact["sample_id"],
                        "case_id": artifact["case_id"],
                        "case_number": artifact["case_number"],
                        "case_status": artifact["case_status"],
                        "artifact_id": artifact["id"],
                        "artifact_type": artifact["artifact_type"],
                        "local_path": artifact["evidence_path"],
                        "sha256": artifact["sha256"],
                    },
                    artifact["created_at"],
                )
                relationship_id = builder.relationship(
                    f"sample:{artifact['sample_id']}",
                    artifact_node_id,
                    f"preserves_{source_family}_artifact",
                    "observed",
                    "high",
                    artifact["claim_label"],
                    artifact["created_at"],
                )
                builder.source(
                    relationship_id,
                    f"{source_family}_artifact",
                    artifact["id"],
                    artifact["filename"],
                    artifact["created_at"],
                    {
                        "case_id": artifact["case_id"],
                        "sample_id": artifact["sample_id"],
                        "artifact_type": artifact["artifact_type"],
                        "sha256": artifact["sha256"],
                        parent_key: artifact[parent_key],
                    },
                    artifact_id=artifact["id"],
                    local_path=artifact["evidence_path"],
                )

        def add_correlation(
            sample_ids: list[str],
            relationship_type: str,
            basis: str,
            confidence: str,
            source_groups: dict[str, list[dict[str, Any]]],
            *,
            suppressed: bool = False,
            suppression_reason: str | None = None,
            identity_key: str | None = None,
        ) -> None:
            for left, right in itertools.combinations(sorted(set(sample_ids)), 2):
                observed_at = max(
                    sample_by_id[left]["created_at"],
                    sample_by_id[right]["created_at"],
                )
                relationship_id = builder.relationship(
                    f"sample:{left}",
                    f"sample:{right}",
                    relationship_type,
                    "inferred",
                    confidence,
                    basis,
                    observed_at,
                    suppressed=suppressed,
                    suppression_reason=suppression_reason,
                    identity_key=identity_key,
                )
                for sample_id in (left, right):
                    for item in source_groups.get(sample_id, []):
                        builder.source(
                            relationship_id,
                            item["kind"],
                            item["record_id"],
                            item["label"],
                            item["occurred_at"],
                            item["detail"],
                            artifact_id=item.get("artifact_id"),
                            local_path=item.get("local_path"),
                        )

        for digest, sample_ids in hash_samples.items():
            if len(set(sample_ids)) < 2:
                continue
            hash_sources = {
                sample_id: [
                    {
                        "kind": "sample_record",
                        "record_id": sample_id,
                        "label": "SHA-256 intake record",
                        "occurred_at": sample_by_id[sample_id]["created_at"],
                        "detail": {
                            "case_id": sample_by_id[sample_id]["case_id"],
                            "sample_id": sample_id,
                            "algorithm": "SHA-256",
                        },
                    }
                ]
                for sample_id in set(sample_ids)
            }
            add_correlation(
                sample_ids,
                "same_apk_hash",
                f"Exact SHA-256 match {digest[:16]}...",
                "high",
                hash_sources,
            )

        for package, sample_ids in package_samples.items():
            if len(set(sample_ids)) < 2:
                continue
            add_correlation(
                sample_ids,
                "shared_package_name",
                f"Exact normalized package match: {package}",
                "high",
                package_sources[package],
            )

        for indicator_id, sample_ids_set in indicator_samples.items():
            sample_ids = sorted(sample_ids_set)
            if len(sample_ids) < 2:
                continue
            metadata = indicator_metadata[indicator_id]
            validation = metadata["validation_status"]
            high_degree = (
                metadata["lead_category"] == "infrastructure"
                and len(sample_ids) >= COMMON_INFRASTRUCTURE_SAMPLE_LIMIT
            )
            suppressed = validation in SUPPRESSED_VALIDATION_STATUSES or high_degree
            if validation == "third_party_sdk":
                suppression_reason = (
                    "Shared third-party SDK infrastructure is not an operator link."
                )
            elif validation in {"malformed", "private", "placeholder"}:
                suppression_reason = (
                    f"{_display_label(validation)} values are not reliable "
                    "cross-case correlations."
                )
            elif high_degree:
                suppression_reason = (
                    "High-degree common infrastructure is suppressed to reduce "
                    "false operator correlations."
                )
            else:
                suppression_reason = None
            relation_type = (
                "shared_certificate"
                if metadata["indicator_type"] == "certificate"
                else f"shared_{metadata['indicator_type']}"
            )
            add_correlation(
                sample_ids,
                relation_type,
                (
                    f"Exact normalized {metadata['indicator_type'].replace('_', ' ')} "
                    "match"
                ),
                metadata["confidence"],
                indicator_sources[indicator_id],
                suppressed=suppressed,
                suppression_reason=suppression_reason,
                identity_key=indicator_id,
            )

        node_count = connection.execute(
            "SELECT COUNT(*) AS count FROM graph_nodes WHERE is_current = 1"
        ).fetchone()["count"]
        relationship_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM graph_relationships WHERE is_current = 1
            """
        ).fetchone()["count"]
    return {
        "node_count": node_count,
        "relationship_count": relationship_count,
    }


def _source_family(source_kind: str) -> str:
    if source_kind in {"case_record", "sample_record"}:
        return "case"
    if source_kind.startswith("static") or source_kind == "finding_rule":
        return "static"
    if source_kind.startswith("dynamic"):
        return "dynamic"
    return "guided"


def list_graph(
    database_path: Path,
    *,
    case_id: str | None = None,
    source: GraphSource = "all",
    confidence: GraphConfidence = "all",
    observed_from: datetime | None = None,
    observed_to: datetime | None = None,
    include_archived: bool = False,
    include_suppressed: bool = False,
) -> dict[str, Any]:
    synchronize_graph(database_path)
    with connect(database_path) as connection:
        node_rows = connection.execute(
            """
            SELECT * FROM graph_nodes
            WHERE is_current = 1
            ORDER BY node_type, label, id
            """
        ).fetchall()
        relationship_rows = connection.execute(
            """
            SELECT * FROM graph_relationships
            WHERE is_current = 1
            ORDER BY relationship_class, relationship_type, id
            """
        ).fetchall()
        source_rows = connection.execute(
            """
            SELECT * FROM graph_relationship_sources
            WHERE is_current = 1
            ORDER BY occurred_at, id
            """
        ).fetchall()
        review_rows = connection.execute(
            """
            SELECT r.*, c.case_number
            FROM graph_relationship_reviews r
            JOIN cases c ON c.id = r.case_id
            ORDER BY r.updated_at, r.id
            """
        ).fetchall()
        case_rows = connection.execute(
            """
            SELECT id, case_number, title, case_status
            FROM cases ORDER BY case_number
            """
        ).fetchall()

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for row in node_rows:
        metadata = _safe_json(row["metadata_json"])
        nodes_by_id[row["id"]] = {
            "id": row["id"],
            "node_type": row["node_type"],
            "label": row["label"],
            "secondary_label": row["secondary_label"],
            "redacted": bool(row["redacted"]),
            "metadata": metadata,
            "first_observed_at": row["first_observed_at"],
            "last_observed_at": row["last_observed_at"],
        }

    sources_by_relationship: dict[str, list[dict[str, Any]]] = {}
    for row in source_rows:
        sources_by_relationship.setdefault(row["relationship_id"], []).append(
            {
                "id": row["id"],
                "source_kind": row["source_kind"],
                "source_family": _source_family(row["source_kind"]),
                "source_record_id": row["source_record_id"],
                "evidence_label": row["evidence_label"],
                "artifact_id": row["artifact_id"],
                "local_path": row["local_path"],
                "occurred_at": row["occurred_at"],
                "detail": _safe_json(row["detail_json"]),
            }
        )

    reviews_by_relationship: dict[str, list[dict[str, Any]]] = {}
    for row in review_rows:
        reviews_by_relationship.setdefault(row["relationship_id"], []).append(
            {
                "case_id": row["case_id"],
                "case_number": row["case_number"],
                "disposition": row["disposition"],
                "note": row["note"],
                "reviewed_by": row["reviewed_by"],
                "reviewed_at": row["reviewed_at"],
                "updated_at": row["updated_at"],
            }
        )

    archived_case_ids = {
        row["id"] for row in case_rows if row["case_status"] == "archived"
    }

    def node_is_archived(node_id: str) -> bool:
        metadata = nodes_by_id[node_id]["metadata"]
        return (
            metadata.get("case_id") in archived_case_ids
            or metadata.get("case_status") == "archived"
        )

    observed_from_value = observed_from.isoformat() if observed_from else None
    observed_to_value = observed_to.isoformat() if observed_to else None
    filtered_relationships: list[dict[str, Any]] = []
    for row in relationship_rows:
        if row["suppressed"] and not include_suppressed:
            continue
        if confidence != "all" and row["confidence"] != confidence:
            continue
        if not include_archived and (
            node_is_archived(row["source_node_id"])
            or node_is_archived(row["target_node_id"])
        ):
            continue
        relationship_sources = sources_by_relationship.get(row["id"], [])
        if source != "all" and not any(
            item["source_family"] == source for item in relationship_sources
        ):
            continue
        if observed_from_value and not any(
            item["occurred_at"] >= observed_from_value
            for item in relationship_sources
        ):
            continue
        if observed_to_value and not any(
            item["occurred_at"] <= observed_to_value
            for item in relationship_sources
        ):
            continue
        filtered_relationships.append(
            {
                "id": row["id"],
                "source_node_id": row["source_node_id"],
                "target_node_id": row["target_node_id"],
                "relationship_type": row["relationship_type"],
                "relationship_class": row["relationship_class"],
                "confidence": row["confidence"],
                "basis": row["basis"],
                "suppressed": bool(row["suppressed"]),
                "suppression_reason": row["suppression_reason"],
                "first_observed_at": row["first_observed_at"],
                "last_observed_at": row["last_observed_at"],
                "sources": relationship_sources,
                "reviews": reviews_by_relationship.get(row["id"], []),
            }
        )

    if case_id:
        seed_node_ids = {
            node_id
            for node_id, node in nodes_by_id.items()
            if node["metadata"].get("case_id") == case_id
            or node_id == f"case:{case_id}"
        }
        filtered_relationships = [
            relationship
            for relationship in filtered_relationships
            if relationship["source_node_id"] in seed_node_ids
            or relationship["target_node_id"] in seed_node_ids
        ]

    included_node_ids = {
        node_id
        for relationship in filtered_relationships
        for node_id in (
            relationship["source_node_id"],
            relationship["target_node_id"],
        )
    }
    nodes = [
        node
        for node_id, node in nodes_by_id.items()
        if node_id in included_node_ids
    ]
    current_suppressed_count = sum(
        bool(row["suppressed"]) for row in relationship_rows
    )
    generated_at = max(
        (row["generated_at"] for row in relationship_rows),
        default=_now(),
    )
    return {
        "generated_at": generated_at,
        "nodes": nodes,
        "relationships": filtered_relationships,
        "cases": [
            {
                "id": row["id"],
                "case_number": row["case_number"],
                "title": row["title"],
                "case_status": row["case_status"],
            }
            for row in case_rows
        ],
        "summary": {
            "node_count": len(nodes),
            "relationship_count": len(filtered_relationships),
            "observed_count": sum(
                item["relationship_class"] == "observed"
                for item in filtered_relationships
            ),
            "inferred_count": sum(
                item["relationship_class"] == "inferred"
                for item in filtered_relationships
            ),
            "suppressed_count": current_suppressed_count,
            "redacted_node_count": sum(item["redacted"] for item in nodes),
        },
        "guardrail": (
            "Correlation is an investigative lead, not proof of common "
            "authorship, ownership, or control."
        ),
    }


def review_relationship(
    database_path: Path,
    relationship_id: str,
    case_id: str,
    disposition: str,
    note: str | None,
) -> dict[str, Any]:
    synchronize_graph(database_path)
    timestamp = _now()
    with connect(database_path) as connection:
        relationship = connection.execute(
            """
            SELECT id FROM graph_relationships
            WHERE id = ? AND is_current = 1
            """,
            (relationship_id,),
        ).fetchone()
        if relationship is None:
            raise GraphRelationshipNotFoundError(relationship_id)
        case = connection.execute(
            """
            SELECT id, case_number, case_status, officer_name
            FROM cases WHERE id = ?
            """,
            (case_id,),
        ).fetchone()
        if case is None:
            raise GraphReviewError(
                "The selected case does not exist."
            )
        source_case_ids = {
            _safe_json(row["detail_json"]).get("case_id")
            for row in connection.execute(
                """
                SELECT detail_json
                FROM graph_relationship_sources
                WHERE relationship_id = ? AND is_current = 1
                """,
                (relationship_id,),
            ).fetchall()
        }
        if case_id not in source_case_ids:
            raise GraphReviewError(
                "The relationship is not supported by evidence from this case."
            )
        if case["case_status"] == "archived":
            raise GraphReviewError(
                "Archived cases are read-only. Restore the case before review."
            )
        normalized_note = note.strip() if note and note.strip() else None
        connection.execute(
            """
            INSERT INTO graph_relationship_reviews (
                id, relationship_id, case_id, disposition, note,
                reviewed_by, reviewed_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(relationship_id, case_id) DO UPDATE SET
                disposition = excluded.disposition,
                note = excluded.note,
                reviewed_by = excluded.reviewed_by,
                reviewed_at = excluded.reviewed_at,
                updated_at = excluded.updated_at
            """,
            (
                str(uuid.uuid4()),
                relationship_id,
                case_id,
                disposition,
                normalized_note,
                case["officer_name"],
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            UPDATE samples
            SET report_status = CASE
                WHEN report_status = 'available' THEN 'outdated'
                ELSE report_status
            END
            WHERE case_id = ?
            """,
            (case_id,),
        )
    record_event(
        database_path,
        "graph_relationship_reviewed",
        (
            f"relationship_id={relationship_id};case_id={case_id};"
            f"disposition={disposition}"
        ),
    )
    return {
        "case_id": case_id,
        "case_number": case["case_number"],
        "disposition": disposition,
        "note": normalized_note,
        "reviewed_by": case["officer_name"],
        "reviewed_at": timestamp,
        "updated_at": timestamp,
    }
