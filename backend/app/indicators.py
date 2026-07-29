from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .db import connect

ELIGIBLE_JOB_STATUSES = {"completed", "partial"}
PLACEHOLDER_SUFFIXES = (
    ".example",
    ".example.com",
    ".invalid",
    ".localhost",
    ".test",
)
SDK_SUFFIXES = (
    "app-measurement.com",
    "appsflyer.com",
    "crashlytics.com",
    "doubleclick.net",
    "facebook.com",
    "firebaseio.com",
    "google-analytics.com",
    "googleapis.com",
)
SENSITIVE_QUERY_NAMES = {
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "key",
    "password",
    "secret",
    "token",
}
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
CERTIFICATE_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")

TYPE_ALIASES = {
    "account": "account",
    "account_or_email": "email",
    "certificate": "certificate",
    "certificate_fingerprint": "certificate",
    "cryptocurrency_wallet": "cryptocurrency_wallet",
    "domain": "domain",
    "email": "email",
    "hash": "hash",
    "ip": "ip_address",
    "ip_address": "ip_address",
    "network_port": "network_port",
    "payment_id": "payment_id",
    "phone": "phone",
    "phone_number": "phone",
    "secret": "secret",
    "url": "url",
    "wallet": "cryptocurrency_wallet",
}

LEAD_CATEGORIES = {
    "account": "communication",
    "certificate": "developer",
    "cryptocurrency_wallet": "financial",
    "domain": "infrastructure",
    "email": "communication",
    "hash": "campaign",
    "ip_address": "infrastructure",
    "network_port": "infrastructure",
    "payment_id": "financial",
    "phone": "communication",
    "secret": "developer",
    "url": "infrastructure",
}


class IndicatorNotFoundError(Exception):
    pass


class IndicatorReviewError(Exception):
    pass


@dataclass(frozen=True)
class NormalizedIndicator:
    indicator_type: str
    display_value: str
    normalized_value: str
    value_fingerprint: str | None
    sensitive: bool
    lead_category: str
    validation_status: str
    confidence: str


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_type(raw_type: str) -> str:
    key = raw_type.strip().lower().replace(" ", "_").replace("-", "_")
    return TYPE_ALIASES.get(key, "account")


def _domain_status(host: str) -> str:
    if host == "localhost" or any(
        host == suffix.removeprefix(".") or host.endswith(suffix)
        for suffix in PLACEHOLDER_SUFFIXES
    ):
        return "placeholder"
    if any(host == suffix or host.endswith(f".{suffix}") for suffix in SDK_SUFFIXES):
        return "third_party_sdk"
    return "valid"


def _normalize_domain(value: str) -> tuple[str, str]:
    host = value.strip().rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return host, "malformed"
    if not DOMAIN_RE.fullmatch(host):
        return host, "malformed"
    return host, _domain_status(host)


def _normalize_url(value: str) -> tuple[str, str, bool]:
    raw = value.strip()
    try:
        parsed = urlsplit(raw)
        host, host_status = _normalize_domain(parsed.hostname or "")
        if parsed.scheme.lower() not in {"http", "https"} or host_status == "malformed":
            return raw, "malformed", False
        port = parsed.port
    except ValueError:
        return raw, "malformed", False

    sensitive = bool(parsed.username or parsed.password)
    query_items = []
    for name, item_value in parse_qsl(parsed.query, keep_blank_values=True):
        if name.lower() in SENSITIVE_QUERY_NAMES:
            query_items.append((name, "[redacted]"))
            sensitive = True
        else:
            query_items.append((name, item_value))
    netloc = host
    if port and not (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    ):
        netloc = f"{host}:{port}"
    normalized = urlunsplit(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            urlencode(query_items),
            "",
        )
    )
    return normalized, host_status, sensitive


def normalize_indicator(
    raw_type: str,
    raw_value: str,
    sensitive: bool = False,
    fingerprint: str | None = None,
) -> NormalizedIndicator:
    indicator_type = _canonical_type(raw_type)
    value = str(raw_value).strip()
    normalized = value
    status = "valid"

    if indicator_type == "domain":
        normalized, status = _normalize_domain(value)
    elif indicator_type == "url":
        normalized, status, url_sensitive = _normalize_url(value)
        sensitive = sensitive or url_sensitive
    elif indicator_type == "ip_address":
        try:
            address = ipaddress.ip_address(value.strip("[]"))
            normalized = address.compressed
            status = (
                "private"
                if address.is_private or address.is_loopback or address.is_link_local
                else "valid"
            )
        except ValueError:
            status = "malformed"
    elif indicator_type == "network_port":
        try:
            port = int(value)
            if not 1 <= port <= 65535:
                raise ValueError
            normalized = str(port)
        except ValueError:
            status = "malformed"
    elif indicator_type == "email":
        normalized = value.lower()
        if not EMAIL_RE.fullmatch(normalized):
            status = "malformed"
        else:
            _, host_status = _normalize_domain(normalized.rsplit("@", 1)[1])
            status = host_status
    elif indicator_type == "phone":
        prefix = "+" if value.startswith("+") else ""
        normalized = prefix + "".join(character for character in value if character.isdigit())
        digits = normalized.removeprefix("+")
        if not 7 <= len(digits) <= 15:
            status = "malformed"
    elif indicator_type == "hash":
        normalized = value.lower()
        if not HASH_RE.fullmatch(normalized):
            status = "malformed"
    elif indicator_type == "certificate":
        normalized = re.sub(r"[^0-9a-fA-F]", "", value).lower()
        if not CERTIFICATE_RE.fullmatch(normalized):
            status = "malformed"
    elif indicator_type in {"payment_id", "account"}:
        normalized = value.lower()
        if len(normalized) < 3:
            status = "malformed"
    elif indicator_type == "cryptocurrency_wallet":
        if not 20 <= len(value) <= 128 or any(character.isspace() for character in value):
            status = "malformed"
    elif indicator_type == "secret":
        sensitive = True
        normalized = fingerprint or _hash(value)
        fingerprint = normalized

    if sensitive:
        fingerprint = fingerprint or _hash(normalized)
        display_value = "[redacted]"
        stored_value = fingerprint
    else:
        display_value = normalized
        stored_value = normalized

    confidence = "high" if status == "valid" else "low"
    if indicator_type in {"account", "phone"} and status == "valid":
        confidence = "medium"
    return NormalizedIndicator(
        indicator_type=indicator_type,
        display_value=display_value,
        normalized_value=stored_value,
        value_fingerprint=fingerprint,
        sensitive=sensitive,
        lead_category=LEAD_CATEGORIES[indicator_type],
        validation_status=status,
        confidence=confidence,
    )


def _evidence_rows(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT
            e.*,
            s.case_id,
            a.artifact_type,
            a.sha256 AS artifact_sha256
        FROM static_evidence e
        JOIN samples s ON s.id = e.sample_id
        JOIN static_analysis_jobs j ON j.id = e.job_id
        JOIN analysis_artifacts a ON a.id = e.source_artifact_id
        WHERE (
                e.category = 'indicator'
                OR (
                    e.category = 'signature'
                    AND e.evidence_type = 'certificate'
                )
              )
          AND j.status IN ('completed', 'partial')
          AND j.id = (
              SELECT latest.id
              FROM static_analysis_jobs latest
              WHERE latest.sample_id = e.sample_id
              ORDER BY latest.created_at DESC
              LIMIT 1
          )
        ORDER BY e.created_at, e.id
        """
    ).fetchall()


def synchronize_indicators(database_path: Path) -> int:
    timestamp = _now()
    synchronized = 0
    with connect(database_path) as connection:
        rows = _evidence_rows(connection)
        connection.execute(
            "UPDATE indicator_observations SET is_current = 0"
        )

        for row in rows:
            try:
                value = json.loads(row["value_json"])
            except json.JSONDecodeError:
                value = {}
            if (
                row["category"] == "signature"
                and row["evidence_type"] == "certificate"
            ):
                raw_type = "Certificate"
                raw_value = str(value.get("sha256") or "")
                value = {
                    **value,
                    "sources": ["Signing certificate"],
                    "occurrences": 1,
                }
            else:
                raw_type = str(value.get("type") or row["evidence_type"])
                raw_value = str(value.get("value") or "")
            indicator = normalize_indicator(
                raw_type,
                raw_value,
                bool(value.get("sensitive")),
                value.get("fingerprint"),
            )
            canonical_key = _hash(
                f"{indicator.indicator_type}\0{indicator.normalized_value}"
            )
            indicator_id = f"ioc-{canonical_key[:24]}"
            connection.execute(
                """
                INSERT INTO indicator_entities (
                    id, canonical_key, indicator_type, display_value,
                    normalized_value, value_fingerprint, sensitive,
                    lead_category, validation_status, confidence,
                    first_observed_at, last_observed_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(canonical_key) DO UPDATE SET
                    display_value = excluded.display_value,
                    value_fingerprint = excluded.value_fingerprint,
                    sensitive = excluded.sensitive,
                    lead_category = excluded.lead_category,
                    validation_status = excluded.validation_status,
                    confidence = excluded.confidence,
                    last_observed_at = excluded.last_observed_at,
                    updated_at = excluded.updated_at
                """,
                (
                    indicator_id,
                    canonical_key,
                    indicator.indicator_type,
                    indicator.display_value,
                    indicator.normalized_value,
                    indicator.value_fingerprint,
                    int(indicator.sensitive),
                    indicator.lead_category,
                    indicator.validation_status,
                    indicator.confidence,
                    row["created_at"],
                    row["created_at"],
                    timestamp,
                    timestamp,
                ),
            )
            source_paths = value.get("sources")
            if not isinstance(source_paths, list):
                source_paths = []
            occurrence_count = value.get("occurrences", 1)
            if not isinstance(occurrence_count, int) or occurrence_count < 1:
                occurrence_count = 1
            observation_id = f"obs-{_hash(row['id'])[:24]}"
            connection.execute(
                """
                INSERT INTO indicator_observations (
                    id, indicator_id, evidence_id, sample_id, case_id,
                    job_id, source_artifact_id, claim_label, tool_name,
                    tool_version, source_paths_json, occurrence_count,
                    observed_at, is_current
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(evidence_id) DO UPDATE SET
                    indicator_id = excluded.indicator_id,
                    sample_id = excluded.sample_id,
                    case_id = excluded.case_id,
                    job_id = excluded.job_id,
                    source_artifact_id = excluded.source_artifact_id,
                    claim_label = excluded.claim_label,
                    tool_name = excluded.tool_name,
                    tool_version = excluded.tool_version,
                    source_paths_json = excluded.source_paths_json,
                    occurrence_count = excluded.occurrence_count,
                    observed_at = excluded.observed_at,
                    is_current = 1
                """,
                (
                    observation_id,
                    indicator_id,
                    row["id"],
                    row["sample_id"],
                    row["case_id"],
                    row["job_id"],
                    row["source_artifact_id"],
                    row["claim_label"],
                    row["tool_name"],
                    row["tool_version"],
                    json.dumps(source_paths, ensure_ascii=True),
                    occurrence_count,
                    row["created_at"],
                ),
            )
            synchronized += 1
    return synchronized


def _identity_requirement(entity: sqlite3.Row) -> str:
    if entity["validation_status"] != "valid":
        return "not_applicable"
    if entity["indicator_type"] in {
        "domain",
        "ip_address",
        "url",
        "certificate",
        "email",
        "phone",
        "account",
        "payment_id",
        "cryptocurrency_wallet",
    }:
        return "requires_legal_process"
    return "not_applicable"


def _attribution_statement(entity: sqlite3.Row) -> str:
    category = entity["lead_category"]
    if category == "infrastructure":
        return (
            "This value is technically associated with APK evidence. It does "
            "not identify who operated the infrastructure."
        )
    if category == "financial":
        return (
            "This financial identifier is present in APK evidence. Account-holder "
            "identity requires authorized records from the provider."
        )
    if category == "communication":
        return (
            "This communication lead is present in APK evidence. It does not "
            "establish ownership or control by a person."
        )
    if category == "developer":
        return (
            "This developer-related clue is present in APK evidence. It may be "
            "shared, copied, or third-party material."
        )
    return (
        "This technical value can support comparison between samples. A match "
        "alone does not prove common authorship or control."
    )


def _related_findings(connection: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    rows = connection.execute(
        """
        SELECT f.id, f.sample_id, f.title, f.severity, f.evidence_ids_json
        FROM findings f
        JOIN risk_snapshots r ON r.id = f.snapshot_id
        WHERE r.is_current = 1
        """
    ).fetchall()
    for row in rows:
        for evidence_id in json.loads(row["evidence_ids_json"]):
            result.setdefault(evidence_id, []).append(
                {
                    "id": row["id"],
                    "sample_id": row["sample_id"],
                    "title": row["title"],
                    "severity": row["severity"],
                }
            )
    return result


def list_indicators(database_path: Path) -> dict[str, Any]:
    synchronize_indicators(database_path)
    with connect(database_path) as connection:
        entities = connection.execute(
            """
            SELECT e.*
            FROM indicator_entities e
            WHERE EXISTS (
                SELECT 1
                FROM indicator_observations o
                WHERE o.indicator_id = e.id AND o.is_current = 1
            )
            ORDER BY e.lead_category, e.indicator_type, e.display_value
            """
        ).fetchall()
        observations = connection.execute(
            """
            SELECT
                o.*,
                c.case_number,
                c.title AS case_title,
                c.case_status,
                s.apk_filename,
                a.artifact_type,
                a.sha256 AS artifact_sha256
            FROM indicator_observations o
            JOIN cases c ON c.id = o.case_id
            JOIN samples s ON s.id = o.sample_id
            JOIN analysis_artifacts a ON a.id = o.source_artifact_id
            WHERE o.is_current = 1
            ORDER BY o.observed_at, o.evidence_id
            """
        ).fetchall()
        reviews = connection.execute(
            """
            SELECT r.*, c.case_number
            FROM indicator_reviews r
            JOIN cases c ON c.id = r.case_id
            """
        ).fetchall()
        related = _related_findings(connection)

    observations_by_indicator: dict[str, list[dict[str, Any]]] = {}
    sample_metadata: dict[str, dict[str, Any]] = {}
    for row in observations:
        finding_items = related.get(row["evidence_id"], [])
        item = {
            "id": row["id"],
            "evidence_id": row["evidence_id"],
            "sample_id": row["sample_id"],
            "case_id": row["case_id"],
            "case_number": row["case_number"],
            "case_title": row["case_title"],
            "case_status": row["case_status"],
            "apk_filename": row["apk_filename"],
            "job_id": row["job_id"],
            "source_artifact_id": row["source_artifact_id"],
            "artifact_type": row["artifact_type"],
            "artifact_sha256": row["artifact_sha256"],
            "claim_label": row["claim_label"],
            "tool_name": row["tool_name"],
            "tool_version": row["tool_version"],
            "source_paths": json.loads(row["source_paths_json"]),
            "occurrence_count": row["occurrence_count"],
            "observed_at": row["observed_at"],
            "related_findings": finding_items,
        }
        observations_by_indicator.setdefault(row["indicator_id"], []).append(item)
        sample_metadata[row["sample_id"]] = {
            "sample_id": row["sample_id"],
            "case_id": row["case_id"],
            "case_number": row["case_number"],
            "case_title": row["case_title"],
            "case_status": row["case_status"],
            "apk_filename": row["apk_filename"],
        }

    reviews_by_indicator: dict[str, list[dict[str, Any]]] = {}
    for row in reviews:
        reviews_by_indicator.setdefault(row["indicator_id"], []).append(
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

    indicators = []
    sample_counts: dict[str, int] = {}
    for entity in entities:
        entity_observations = observations_by_indicator.get(entity["id"], [])
        case_ids = {item["case_id"] for item in entity_observations}
        sample_ids = {item["sample_id"] for item in entity_observations}
        for sample_id in sample_ids:
            sample_counts[sample_id] = sample_counts.get(sample_id, 0) + 1
        indicators.append(
            {
                "id": entity["id"],
                "indicator_type": entity["indicator_type"],
                "display_value": entity["display_value"],
                "sensitive": bool(entity["sensitive"]),
                "value_fingerprint": entity["value_fingerprint"],
                "lead_category": entity["lead_category"],
                "validation_status": entity["validation_status"],
                "confidence": entity["confidence"],
                "first_observed_at": min(
                    item["observed_at"] for item in entity_observations
                ),
                "last_observed_at": max(
                    item["observed_at"] for item in entity_observations
                ),
                "sample_count": len(sample_ids),
                "case_count": len(case_ids),
                "external_identity_status": _identity_requirement(entity),
                "attribution_statement": _attribution_statement(entity),
                "observations": entity_observations,
                "reviews": reviews_by_indicator.get(entity["id"], []),
            }
        )

    samples = [
        {**sample, "indicator_count": sample_counts.get(sample_id, 0)}
        for sample_id, sample in sorted(
            sample_metadata.items(),
            key=lambda item: (
                item[1]["case_number"].lower(),
                item[1]["apk_filename"].lower(),
            ),
        )
    ]
    return {
        "indicators": indicators,
        "samples": samples,
        "summary": {
            "indicator_count": len(indicators),
            "needs_review_count": sum(
                {
                    observation["case_id"]
                    for observation in item["observations"]
                }
                - {
                    review["case_id"]
                    for review in item["reviews"]
                    if review["disposition"] != "unreviewed"
                }
                != set()
                for item in indicators
            ),
            "correlated_count": sum(
                item["sample_count"] > 1 for item in indicators
            ),
            "flagged_count": sum(
                item["validation_status"] != "valid" for item in indicators
            ),
        },
    }


def review_indicator(
    database_path: Path,
    indicator_id: str,
    case_id: str,
    disposition: str,
    note: str | None,
) -> dict[str, Any]:
    timestamp = _now()
    with connect(database_path) as connection:
        context = connection.execute(
            """
            SELECT c.case_status, c.officer_name, c.case_number
            FROM indicator_entities e
            JOIN indicator_observations o ON o.indicator_id = e.id
            JOIN cases c ON c.id = o.case_id
            WHERE e.id = ? AND c.id = ? AND o.is_current = 1
            LIMIT 1
            """,
            (indicator_id, case_id),
        ).fetchone()
        if context is None:
            raise IndicatorNotFoundError
        if context["case_status"] == "archived":
            raise IndicatorReviewError(
                "Archived cases are read-only. Restore the case before review."
            )
        review_id = str(uuid.uuid4())
        connection.execute(
            """
            INSERT INTO indicator_reviews (
                id, indicator_id, case_id, disposition, note, reviewed_by,
                reviewed_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(indicator_id, case_id) DO UPDATE SET
                disposition = excluded.disposition,
                note = excluded.note,
                reviewed_by = excluded.reviewed_by,
                reviewed_at = excluded.reviewed_at,
                updated_at = excluded.updated_at
            """,
            (
                review_id,
                indicator_id,
                case_id,
                disposition,
                note.strip() if note and note.strip() else None,
                context["officer_name"],
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO audit_log (occurred_at, action, detail)
            VALUES (?, 'indicator_reviewed', ?)
            """,
            (
                timestamp,
                (
                    f"indicator={indicator_id};case={case_id};"
                    f"disposition={disposition}"
                ),
            ),
        )
        connection.execute(
            """
            UPDATE samples
            SET report_status = 'outdated'
            WHERE case_id = ? AND report_status = 'available'
            """,
            (case_id,),
        )
    return {
        "case_id": case_id,
        "case_number": context["case_number"],
        "disposition": disposition,
        "note": note.strip() if note and note.strip() else None,
        "reviewed_by": context["officer_name"],
        "reviewed_at": timestamp,
        "updated_at": timestamp,
    }
