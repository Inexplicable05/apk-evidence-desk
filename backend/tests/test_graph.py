from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db import connect, run_migrations
from backend.app.graph import GraphReviewError, list_graph, review_relationship
from backend.app.main import create_app
from backend.app.reports import generate_report
from backend.tests.test_indicators import _seed_indicators


def _settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_directory=tmp_path,
        database_path=tmp_path / "graph.sqlite3",
        evidence_directory=tmp_path / "evidence",
        sandbox_directory=tmp_path / "sandbox",
    )
    settings.ensure_directories()
    run_migrations(settings.database_path)
    return settings


def _seed_graph(settings: Settings) -> None:
    _seed_indicators(settings)
    timestamp = datetime.now(UTC).isoformat()
    runtime_artifact = settings.evidence_directory / "runtime.pcap"
    runtime_artifact.write_bytes(b"preserved runtime evidence")
    with connect(settings.database_path) as connection:
        connection.executemany(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type, display_name,
                value_json, claim_label, source_artifact_id, tool_name,
                tool_version, created_at
            )
            VALUES (?, ?, ?, 'identity', 'package_name', 'Package name', ?,
                    'Found in APK', ?, 'Androguard', '4.1.4', ?)
            """,
            [
                (
                    "package-1",
                    "job-1",
                    "sample-1",
                    json.dumps("org.example.shared"),
                    "artifact-1",
                    timestamp,
                ),
                (
                    "package-2",
                    "job-2",
                    "sample-2",
                    json.dumps("org.example.shared"),
                    "artifact-2",
                    timestamp,
                ),
            ],
        )
        connection.execute(
            """
            INSERT INTO static_evidence (
                id, job_id, sample_id, category, evidence_type, display_name,
                value_json, claim_label, source_artifact_id, tool_name,
                tool_version, created_at
            )
            VALUES (
                'sdk-domain-2', 'job-2', 'sample-2', 'indicator', 'domain',
                'Indicator', ?, 'Found in APK', 'artifact-2',
                'Androguard', '4.1.4', ?
            )
            """,
            (
                json.dumps(
                    {
                        "type": "Domain",
                        "value": "www.googleapis.com",
                        "sources": ["classes.dex"],
                    }
                ),
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO risk_snapshots (
                id, sample_id, static_job_id, rule_set_version,
                evidence_fingerprint, overall_risk, risk_points,
                coverage_status, explanation_json, is_current, generated_at
            )
            VALUES (
                'snapshot-graph', 'sample-1', 'job-1', 'graph-test-1',
                ?, 'medium', 25, 'complete', '[]', 1, ?
            )
            """,
            ("e" * 64, timestamp),
        )
        connection.execute(
            """
            INSERT INTO findings (
                id, snapshot_id, sample_id, rule_id, category, title,
                severity, confidence, analysis_type, claim_status,
                why_it_matters, recommended_next_step, evidence_ids_json,
                source_summary_json, score_contribution, created_at
            )
            VALUES (
                'finding-graph', 'snapshot-graph', 'sample-1',
                'shared-domain-rule', 'network', 'Suspicious shared domain',
                'medium', 'high', 'static', 'possible',
                'The domain may connect samples.', 'Review preserved sources.',
                ?, '[]', 25, ?
            )
            """,
            (json.dumps(["domain-1"]), timestamp),
        )
        connection.execute(
            """
            INSERT INTO sandbox_profiles (
                id, avd_name, config_path, system_image, android_api,
                architecture, is_selected, approved_at,
                clean_snapshot_name, clean_snapshot_verified_at,
                baseline_package_fingerprint, created_at, updated_at
            )
            VALUES (
                'profile-graph', 'GraphSandbox', 'config.ini',
                'system-images/android-35/google_apis/x86_64/', '35',
                'x86_64', 1, ?, 'clean', ?, ?, ?, ?
            )
            """,
            (timestamp, timestamp, "b" * 64, timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO dynamic_runs (
                id, sample_id, sandbox_profile_id, status, progress, message,
                package_name, run_timeout_seconds, artifact_limit_bytes,
                cleanup_status, environment_json, summary_json,
                created_at, started_at, completed_at
            )
            VALUES (
                'run-graph', 'sample-1', 'profile-graph', 'completed', 100,
                'Complete', 'org.example.shared', 60, 1000000, 'restored',
                '{}', '{}', ?, ?, ?
            )
            """,
            (timestamp, timestamp, timestamp),
        )
        connection.execute(
            """
            INSERT INTO dynamic_events (
                id, run_id, event_type, category, source, confidence,
                detail_json, observed_at
            )
            VALUES (
                'runtime-domain', 'run-graph', 'dns_query', 'network',
                'network_pcap', 'high', ?, ?
            )
            """,
            (json.dumps({"query": "runtime.example.org"}), timestamp),
        )
        connection.execute(
            """
            INSERT INTO dynamic_artifacts (
                id, run_id, artifact_type, filename, evidence_path,
                mime_type, sha256, file_size, created_at
            )
            VALUES (
                'runtime-artifact', 'run-graph', 'network_pcap',
                'runtime.pcap', ?, 'application/vnd.tcpdump.pcap',
                ?, ?, ?
            )
            """,
            (
                str(runtime_artifact),
                "c" * 64,
                runtime_artifact.stat().st_size,
                timestamp,
            ),
        )
        connection.execute(
            """
            UPDATE samples SET report_status = 'available'
            """
        )


def test_graph_builds_reproducible_provenance_and_redacts_sensitive_values(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_graph(settings)

    first = list_graph(settings.database_path)
    second = list_graph(settings.database_path)

    assert {item["id"] for item in first["nodes"]} == {
        item["id"] for item in second["nodes"]
    }
    assert {item["id"] for item in first["relationships"]} == {
        item["id"] for item in second["relationships"]
    }
    assert len(first["relationships"]) == len(
        {item["id"] for item in first["relationships"]}
    )
    assert {
        "case",
        "sample",
        "hash",
        "package",
        "certificate",
        "indicator",
        "finding",
        "evidence",
    }.issubset({item["node_type"] for item in first["nodes"]})

    shared_domain = next(
        item
        for item in first["relationships"]
        if item["relationship_type"] == "shared_domain"
    )
    assert shared_domain["relationship_class"] == "inferred"
    assert shared_domain["confidence"] == "high"
    assert {source["source_record_id"] for source in shared_domain["sources"]} == {
        "domain-1",
        "domain-2",
    }
    assert any(
        item["relationship_type"] == "shared_package_name"
        for item in first["relationships"]
    )
    assert any(
        item["relationship_type"] == "supported_by"
        and item["relationship_class"] == "observed"
        for item in first["relationships"]
    )
    serialized = json.dumps(first)
    assert "sk-****7890" not in serialized
    assert any(
        item["redacted"] and item["label"].startswith("[redacted")
        for item in first["nodes"]
    )


def test_graph_suppresses_common_sdk_links_and_filters_sources(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_graph(settings)

    default_graph = list_graph(settings.database_path)
    assert not any(
        item["relationship_type"] == "shared_domain"
        and item["suppression_reason"]
        for item in default_graph["relationships"]
    )
    assert default_graph["summary"]["suppressed_count"] >= 1

    expanded = list_graph(settings.database_path, include_suppressed=True)
    sdk_link = next(
        item
        for item in expanded["relationships"]
        if item["relationship_type"] == "shared_domain"
        and item["suppressed"]
    )
    assert "third-party SDK" in sdk_link["suppression_reason"]

    dynamic_only = list_graph(settings.database_path, source="dynamic")
    assert dynamic_only["relationships"]
    assert all(
        any(source["source_family"] == "dynamic" for source in item["sources"])
        for item in dynamic_only["relationships"]
    )
    assert any(
        source["local_path"] and source["artifact_id"] == "runtime-artifact"
        for item in dynamic_only["relationships"]
        for source in item["sources"]
    )


def test_relationship_review_is_case_scoped_and_does_not_change_sources(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_graph(settings)
    graph = list_graph(settings.database_path)
    relationship = next(
        item
        for item in graph["relationships"]
        if item["relationship_type"] == "shared_domain"
    )
    source_ids = {item["id"] for item in relationship["sources"]}

    review = review_relationship(
        settings.database_path,
        relationship["id"],
        "case-1",
        "needs_expert",
        "Confirm through lawful provider records.",
    )
    refreshed = list_graph(settings.database_path)
    refreshed_relationship = next(
        item
        for item in refreshed["relationships"]
        if item["id"] == relationship["id"]
    )

    assert review["reviewed_by"] == "Officer 1"
    assert refreshed_relationship["reviews"][0]["note"].startswith("Confirm")
    assert {item["id"] for item in refreshed_relationship["sources"]} == source_ids
    with connect(settings.database_path) as connection:
        report_status = connection.execute(
            "SELECT report_status FROM samples WHERE id = 'sample-1'"
        ).fetchone()["report_status"]
        connection.execute(
            "UPDATE cases SET case_status = 'archived' WHERE id = 'case-1'"
        )
    assert report_status == "outdated"
    with pytest.raises(GraphReviewError, match="read-only"):
        review_relationship(
            settings.database_path,
            relationship["id"],
            "case-1",
            "confirmed",
            None,
        )


def test_graph_api_filters_by_case_and_saves_review(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _seed_graph(settings)

    with TestClient(create_app(settings)) as client:
        response = client.get(
            "/api/v1/evidence-graph",
            params={"case_id": "case-1", "confidence": "high"},
        )
        assert response.status_code == 200
        graph = response.json()
        shared = next(
            item
            for item in graph["relationships"]
            if item["relationship_type"] == "shared_domain"
        )
        review = client.put(
            f"/api/v1/evidence-graph/relationships/{shared['id']}/review",
            json={
                "case_id": "case-1",
                "disposition": "confirmed",
                "note": "Evidence IDs checked.",
            },
        )

    assert review.status_code == 200
    assert review.json()["disposition"] == "confirmed"


def test_report_contains_redacted_source_linked_correlation_summary(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    _seed_graph(settings)

    report = generate_report(settings, "case-1", ["sample-1"])
    files = {
        item["file_type"]: Path(item["local_path"])
        for item in report["files"]
    }
    snapshot_text = files["snapshot_json"].read_text(encoding="utf-8")
    snapshot = json.loads(snapshot_text)
    shared = next(
        item
        for item in snapshot["correlations"]["relationships"]
        if item["relationship_type"] == "shared_domain"
    )
    html = files["technical_html"].read_text(encoding="utf-8")

    assert snapshot["schema_version"] == "1.1.0"
    assert shared["relationship_class"] == "inferred"
    assert {
        source["source_record_id"] for source in shared["source_records"]
    } == {"domain-1", "domain-2"}
    assert "Evidence correlations" in html
    assert "shared_domain" in html
    assert "sk-****7890" not in json.dumps(snapshot["correlations"])
