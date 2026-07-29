from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.app.findings as findings_module
from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.findings import (
    FindingReviewError,
    calculate_risk,
    ensure_snapshot,
    list_finding_samples,
    load_rule_set,
    recalculate_sample,
    review_finding,
)
from backend.app.main import create_app


def _settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "findings.sqlite3",
        evidence_directory=tmp_path / "evidence",
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _seed_evidence(settings: Settings) -> str:
    timestamp = datetime.now(UTC).isoformat()
    sample_id = "sample-findings"
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO cases (
                id, case_number, title, officer_name, case_status,
                evidence_path, created_at, updated_at
            )
            VALUES (
                'case-findings', 'CYBER-FIND-001', 'Finding review',
                'Officer Rao', 'active', ?, ?, ?
            )
            """,
            (str(settings.evidence_directory), timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO samples (
                id, case_id, apk_filename, sha256, static_status,
                dynamic_status, report_status, created_at, file_size
            )
            VALUES (
                ?, 'case-findings', 'evidence.apk', ?, 'completed',
                'not_started', 'not_available', ?, 4096
            )
            """,
            (sample_id, "a" * 64, timestamp),
        )
        connection.execute(
            """
            INSERT INTO static_analysis_jobs (
                id, sample_id, status, progress, message, tool_name,
                tool_version, previous_sample_status, created_at,
                started_at, completed_at
            )
            VALUES (
                'job-findings', ?, 'completed', 100, 'Complete',
                'Androguard', '4.1.4', 'not_started', ?, ?, ?
            )
            """,
            (sample_id, timestamp, timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO analysis_artifacts (
                id, job_id, sample_id, artifact_type, tool_name,
                tool_version, evidence_path, sha256, file_size, created_at
            )
            VALUES (
                'artifact-findings', 'job-findings', ?,
                'advanced_source_index', 'Androguard', '4.1.4',
                'advanced-source-index.json', ?, 100, ?
            )
            """,
            (sample_id, "b" * 64, timestamp),
        )
        evidence = [
            (
                "evidence-sms",
                "permission",
                "requested_permission",
                "Read SMS",
                {
                    "name": "android.permission.READ_SMS",
                    "short_name": "READ SMS",
                    "group": "Messages",
                    "risk": "high",
                },
                "Requested by APK",
            ),
            (
                "evidence-camera",
                "permission",
                "requested_permission",
                "Camera",
                {
                    "name": "android.permission.CAMERA",
                    "short_name": "CAMERA",
                    "group": "Camera",
                    "risk": "high",
                },
                "Requested by APK",
            ),
            (
                "evidence-accessibility",
                "behavior",
                "accessibility_service",
                "Accessibility service",
                {
                    "id": "accessibility_service",
                    "label": "Accessibility service",
                    "evidence": [
                        "android.permission.BIND_ACCESSIBILITY_SERVICE"
                    ],
                },
                "Found in APK",
            ),
            (
                "evidence-reflection",
                "code_finding",
                "reflection",
                "Runtime reflection clue",
                {
                    "id": "reflection",
                    "title": "Runtime reflection clue",
                    "severity": "medium",
                    "confidence": "medium",
                },
                "Suspected capability",
            ),
            (
                "evidence-domain",
                "indicator",
                "domain",
                "Domain",
                {
                    "type": "Domain",
                    "value": "command.example.test",
                    "sensitive": False,
                },
                "Found in APK",
            ),
        ]
        connection.executemany(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label, source_artifact_id,
                tool_name, tool_version, created_at
            )
            VALUES (
                ?, 'job-findings', ?, ?, ?, ?, ?, ?,
                'artifact-findings', 'Androguard', '4.1.4', ?
            )
            """,
            [
                (
                    evidence_id,
                    sample_id,
                    category,
                    evidence_type,
                    display_name,
                    json.dumps(value),
                    claim_label,
                    timestamp,
                )
                for (
                    evidence_id,
                    category,
                    evidence_type,
                    display_name,
                    value,
                    claim_label,
                ) in evidence
            ],
        )
    return sample_id


def test_findings_are_grouped_scored_and_traceable(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)

    samples = list_finding_samples(settings.database_path)
    snapshot = samples[0]["snapshot"]

    assert samples[0]["sample_id"] == sample_id
    assert snapshot["rule_set_version"] == "1.0.0"
    assert snapshot["overall_risk"] == "high"
    assert snapshot["risk_points"] == 112
    assert len(snapshot["findings"]) == 4
    phone_access = next(
        item
        for item in snapshot["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )
    assert phone_access["analysis_type"] == "static"
    assert phone_access["claim_status"] == "possible"
    assert set(phone_access["evidence_ids"]) == {
        "evidence-camera",
        "evidence-sms",
    }
    assert all(
        source["artifact_sha256"] == "b" * 64
        for source in phone_access["sources"]
    )
    assert "Multiple severe findings" in snapshot["explanation"][0]

    first_snapshot_id = snapshot["id"]
    second_load = list_finding_samples(settings.database_path)
    assert second_load[0]["snapshot"]["id"] == first_snapshot_id
    with connect(settings.database_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM risk_snapshots"
        ).fetchone()[0]
    assert count == 1


def test_review_survives_same_evidence_recalculation_and_is_audited(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)
    snapshot = list_finding_samples(settings.database_path)[0]["snapshot"]
    finding = next(
        item
        for item in snapshot["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )

    review = review_finding(
        settings.database_path,
        finding["id"],
        "relevant",
        "Permission combination is relevant to the complaint.",
    )
    recalculated = recalculate_sample(settings.database_path, sample_id)
    reviewed = next(
        item
        for item in recalculated["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )

    assert review["reviewed_by"] == "Officer Rao"
    assert recalculated["id"] != snapshot["id"]
    assert reviewed["review"]["disposition"] == "relevant"
    assert reviewed["review"]["note"].startswith("Permission combination")
    with connect(settings.database_path) as connection:
        actions = {
            row["action"]
            for row in connection.execute(
                "SELECT action FROM audit_log"
            ).fetchall()
        }
    assert {"findings_recalculated", "finding_reviewed"} <= actions


def test_changed_evidence_invalidates_prior_review(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)
    snapshot = list_finding_samples(settings.database_path)[0]["snapshot"]
    finding = next(
        item
        for item in snapshot["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )
    review_finding(
        settings.database_path,
        finding["id"],
        "relevant",
        "Reviewed against the original evidence set.",
    )
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            UPDATE static_evidence
            SET value_json = ?
            WHERE id = 'evidence-camera'
            """,
            (
                json.dumps(
                    {
                        "name": "android.permission.CAMERA",
                        "short_name": "CAMERA",
                        "group": "Camera",
                        "risk": "standard",
                    }
                ),
            ),
        )

    ensure_snapshot(settings.database_path, sample_id)
    updated = list_finding_samples(settings.database_path)[0]["snapshot"]
    reviewed = next(
        item
        for item in updated["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )

    assert updated["evidence_fingerprint"] != snapshot["evidence_fingerprint"]
    assert reviewed["evidence_ids"] == ["evidence-sms"]
    assert reviewed["review"]["disposition"] == "unreviewed"


def test_rule_version_change_preserves_history_and_requires_new_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)
    original = list_finding_samples(settings.database_path)[0]["snapshot"]
    finding = next(
        item
        for item in original["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )
    review_finding(
        settings.database_path,
        finding["id"],
        "relevant",
        "Reviewed under rule version 1.0.0.",
    )
    next_rules = copy.deepcopy(load_rule_set())
    next_rules["version"] = "1.1.0"
    monkeypatch.setattr(
        findings_module,
        "load_rule_set",
        lambda: next_rules,
    )

    ensure_snapshot(settings.database_path, sample_id)
    updated = list_finding_samples(settings.database_path)[0]["snapshot"]
    updated_finding = next(
        item
        for item in updated["findings"]
        if item["rule_id"] == "high_risk_phone_access"
    )

    assert updated["id"] != original["id"]
    assert updated["rule_set_version"] == "1.1.0"
    assert updated_finding["review"]["disposition"] == "unreviewed"
    with connect(settings.database_path) as connection:
        snapshots = connection.execute(
            """
            SELECT rule_set_version, is_current
            FROM risk_snapshots
            ORDER BY generated_at
            """
        ).fetchall()
    assert {(row["rule_set_version"], row["is_current"]) for row in snapshots} == {
        ("1.0.0", 0),
        ("1.1.0", 1),
    }


def test_archived_case_rejects_review(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _seed_evidence(settings)
    snapshot = list_finding_samples(settings.database_path)[0]["snapshot"]
    with connect(settings.database_path) as connection:
        connection.execute(
            "UPDATE cases SET case_status = 'archived'"
        )

    with pytest.raises(FindingReviewError, match="Archived cases"):
        review_finding(
            settings.database_path,
            snapshot["findings"][0]["id"],
            "not_relevant",
            None,
        )


def test_conflicting_tool_evidence_reduces_finding_confidence(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)
    timestamp = datetime.now(UTC).isoformat()
    with connect(settings.database_path) as connection:
        connection.execute(
            """
            INSERT INTO analysis_artifacts (
                id, job_id, sample_id, artifact_type, tool_name,
                tool_version, evidence_path, sha256, file_size, created_at
            )
            VALUES (
                'artifact-other', 'job-findings', ?, 'normalized_result',
                'Other tool', '2.0', 'other.json', ?, 100, ?
            )
            """,
            (sample_id, "c" * 64, timestamp),
        )
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label, source_artifact_id,
                tool_name, tool_version, created_at
            )
            VALUES (
                'evidence-debug-true', 'job-findings', ?, 'behavior',
                'debuggable', 'Debug mode', 'true', 'Found in APK',
                'artifact-findings', 'Androguard', '4.1.4', ?
            )
            """,
            (sample_id, timestamp),
        )
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type,
                display_name, value_json, claim_label, source_artifact_id,
                tool_name, tool_version, created_at
            )
            VALUES (
                'evidence-debug-false', 'job-findings', ?, 'behavior',
                'debuggable', 'Debug mode', 'false', 'Found in APK',
                'artifact-other', 'Other tool', '2.0', ?
            )
            """,
            (sample_id, timestamp),
        )

    snapshot = list_finding_samples(settings.database_path)[0]["snapshot"]
    finding = next(
        item
        for item in snapshot["findings"]
        if item["rule_id"] == "insecure_app_configuration"
    )

    assert finding["evidence_conflict"] is True
    assert finding["confidence"] == "medium"
    assert finding["score_contribution"] == 14
    assert {source["tool_name"] for source in finding["sources"]} == {
        "Androguard",
        "Other tool",
    }


def test_risk_guardrails_require_corroboration() -> None:
    scoring = load_rule_set()["scoring"]
    low_confidence_severe = [
        {
            "severity": "high",
            "confidence": "low",
            "analysis_type": "static",
            "claim_status": "possible",
            "category": "Code",
            "score_contribution": 14,
        }
    ]
    one_static_high = [
        {
            "severity": "high",
            "confidence": "high",
            "analysis_type": "static",
            "claim_status": "possible",
            "category": "Phone access",
            "score_contribution": 45,
        }
    ]

    assert calculate_risk(low_confidence_severe, scoring)[0] == (
        "needs_expert_review"
    )
    assert calculate_risk(one_static_high, scoring)[0] == "medium"


def test_findings_api_lists_recalculates_and_reviews(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    sample_id = _seed_evidence(settings)

    with TestClient(create_app(settings)) as client:
        listed = client.get("/api/v1/findings/samples")
        snapshot = listed.json()["samples"][0]["snapshot"]
        finding_id = snapshot["findings"][0]["id"]
        reviewed = client.post(
            f"/api/v1/findings/{finding_id}/review",
            json={
                "disposition": "referred",
                "note": "Referred to the cyber laboratory.",
            },
        )
        recalculated = client.post(
            f"/api/v1/findings/samples/{sample_id}/recalculate"
        )

    assert listed.status_code == 200
    assert snapshot["overall_risk"] == "high"
    assert reviewed.status_code == 200
    assert reviewed.json()["reviewed_by"] == "Officer Rao"
    assert recalculated.status_code == 200
    referred = next(
        item
        for item in recalculated.json()["findings"]
        if item["rule_id"]
        == next(
            finding["rule_id"]
            for finding in snapshot["findings"]
            if finding["id"] == finding_id
        )
    )
    assert referred["review"]["disposition"] == "referred"
