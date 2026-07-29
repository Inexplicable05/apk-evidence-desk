from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from pathlib import Path

Migration = tuple[int, str, Callable[[sqlite3.Connection], None]]


def _migration_001(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_audit_log_occurred_at
            ON audit_log (occurred_at DESC)
        """
    )


def _migration_002(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE cases (
            id TEXT PRIMARY KEY,
            case_number TEXT NOT NULL COLLATE NOCASE UNIQUE,
            title TEXT NOT NULL,
            officer_name TEXT NOT NULL,
            agency_unit TEXT,
            case_status TEXT NOT NULL DEFAULT 'active'
                CHECK (case_status IN ('active', 'archived')),
            evidence_path TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            archived_at TEXT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE samples (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            apk_filename TEXT NOT NULL,
            sha256 TEXT NOT NULL COLLATE NOCASE,
            static_status TEXT NOT NULL DEFAULT 'not_started'
                CHECK (
                    static_status IN (
                        'not_started', 'queued', 'running', 'partial',
                        'completed', 'failed'
                    )
                ),
            dynamic_status TEXT NOT NULL DEFAULT 'not_started'
                CHECK (
                    dynamic_status IN (
                        'not_started', 'queued', 'running', 'partial',
                        'completed', 'failed'
                    )
                ),
            report_status TEXT NOT NULL DEFAULT 'not_available'
                CHECK (
                    report_status IN (
                        'not_available', 'available', 'outdated', 'failed'
                    )
                ),
            created_at TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        "CREATE INDEX idx_cases_updated_at ON cases (updated_at DESC)"
    )
    connection.execute(
        "CREATE INDEX idx_cases_status ON cases (case_status, updated_at DESC)"
    )
    connection.execute(
        "CREATE INDEX idx_cases_number ON cases (case_number)"
    )
    connection.execute(
        "CREATE INDEX idx_cases_title ON cases (title)"
    )
    connection.execute(
        "CREATE INDEX idx_cases_officer ON cases (officer_name)"
    )
    connection.execute(
        "CREATE INDEX idx_samples_case_id ON samples (case_id)"
    )
    connection.execute(
        "CREATE INDEX idx_samples_filename ON samples (apk_filename)"
    )
    connection.execute(
        "CREATE INDEX idx_samples_sha256 ON samples (sha256)"
    )


def _migration_003(connection: sqlite3.Connection) -> None:
    connection.execute(
        "ALTER TABLE cases ADD COLUMN source_description TEXT"
    )
    connection.execute("ALTER TABLE cases ADD COLUMN case_notes TEXT")
    connection.execute(
        "ALTER TABLE cases ADD COLUMN legal_authorization TEXT"
    )
    connection.execute(
        """
        ALTER TABLE cases ADD COLUMN collection_timezone TEXT
        NOT NULL DEFAULT 'UTC'
        """
    )
    connection.execute("ALTER TABLE samples ADD COLUMN md5 TEXT")
    connection.execute("ALTER TABLE samples ADD COLUMN sha1 TEXT")
    connection.execute("ALTER TABLE samples ADD COLUMN file_size INTEGER")
    connection.execute("ALTER TABLE samples ADD COLUMN evidence_path TEXT")
    connection.execute(
        "ALTER TABLE samples ADD COLUMN original_source_path TEXT"
    )
    connection.execute("ALTER TABLE samples ADD COLUMN collected_at TEXT")
    connection.execute(
        "ALTER TABLE samples ADD COLUMN source_modified_at TEXT"
    )
    connection.execute(
        """
        CREATE TABLE supporting_evidence (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            original_source_path TEXT NOT NULL,
            evidence_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            collected_at TEXT NOT NULL,
            source_description TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE chain_of_custody (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            sample_id TEXT,
            evidence_id TEXT,
            occurred_at TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (evidence_id)
                REFERENCES supporting_evidence (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_supporting_evidence_case
        ON supporting_evidence (case_id, collected_at DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_chain_of_custody_case
        ON chain_of_custody (case_id, occurred_at DESC)
        """
    )


def _migration_004(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE static_analysis_jobs (
            id TEXT PRIMARY KEY,
            sample_id TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'queued', 'running', 'partial', 'completed',
                        'failed', 'cancelled'
                    )
                ),
            progress INTEGER NOT NULL DEFAULT 0
                CHECK (progress BETWEEN 0 AND 100),
            message TEXT NOT NULL,
            error_code TEXT,
            partial_reason TEXT,
            tool_name TEXT NOT NULL DEFAULT 'Androguard',
            tool_version TEXT,
            previous_sample_status TEXT NOT NULL DEFAULT 'not_started',
            result_json TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE analysis_artifacts (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            tool_version TEXT,
            evidence_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (job_id)
                REFERENCES static_analysis_jobs (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE static_evidence (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            category TEXT NOT NULL
                CHECK (
                    category IN (
                        'identity', 'signature', 'permission',
                        'component', 'behavior'
                    )
                ),
            evidence_type TEXT NOT NULL,
            display_name TEXT NOT NULL,
            value_json TEXT NOT NULL,
            claim_label TEXT NOT NULL
                CHECK (
                    claim_label IN ('Found in APK', 'Requested by APK')
                ),
            source_artifact_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (job_id)
                REFERENCES static_analysis_jobs (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (source_artifact_id)
                REFERENCES analysis_artifacts (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE UNIQUE INDEX idx_static_job_active_sample
        ON static_analysis_jobs (sample_id)
        WHERE status IN ('queued', 'running')
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_static_jobs_sample
        ON static_analysis_jobs (sample_id, created_at DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_static_evidence_job
        ON static_evidence (job_id, category, evidence_type)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_analysis_artifacts_job
        ON analysis_artifacts (job_id, artifact_type)
        """
    )


def _migration_005(connection: sqlite3.Connection) -> None:
    connection.execute(
        "ALTER TABLE static_evidence RENAME TO static_evidence_phase04"
    )
    connection.execute(
        """
        CREATE TABLE static_evidence (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            category TEXT NOT NULL
                CHECK (
                    category IN (
                        'identity', 'signature', 'permission',
                        'component', 'behavior', 'advanced_inventory',
                        'code_finding', 'indicator', 'sdk', 'protection',
                        'integrity', 'tool_coverage'
                    )
                ),
            evidence_type TEXT NOT NULL,
            display_name TEXT NOT NULL,
            value_json TEXT NOT NULL,
            claim_label TEXT NOT NULL
                CHECK (
                    claim_label IN (
                        'Found in APK', 'Requested by APK',
                        'Found in code', 'Suspected capability',
                        'Suspected protection', 'Analysis limitation',
                        'Analysis coverage'
                    )
                ),
            source_artifact_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (job_id)
                REFERENCES static_analysis_jobs (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (source_artifact_id)
                REFERENCES analysis_artifacts (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        INSERT INTO static_evidence (
            id, job_id, sample_id, category, evidence_type, display_name,
            value_json, claim_label, source_artifact_id, tool_name,
            tool_version, created_at
        )
        SELECT
            id, job_id, sample_id, category, evidence_type, display_name,
            value_json, claim_label, source_artifact_id, tool_name,
            tool_version, created_at
        FROM static_evidence_phase04
        """
    )
    connection.execute("DROP TABLE static_evidence_phase04")
    connection.execute(
        """
        CREATE INDEX idx_static_evidence_job
        ON static_evidence (job_id, category, evidence_type)
        """
    )


def _migration_006(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE risk_snapshots (
            id TEXT PRIMARY KEY,
            sample_id TEXT NOT NULL,
            static_job_id TEXT NOT NULL,
            rule_set_version TEXT NOT NULL,
            evidence_fingerprint TEXT NOT NULL,
            overall_risk TEXT NOT NULL
                CHECK (
                    overall_risk IN (
                        'low', 'medium', 'high', 'critical',
                        'needs_expert_review'
                    )
                ),
            risk_points INTEGER NOT NULL CHECK (risk_points >= 0),
            coverage_status TEXT NOT NULL
                CHECK (coverage_status IN ('complete', 'partial')),
            coverage_note TEXT,
            explanation_json TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 1
                CHECK (is_current IN (0, 1)),
            generated_at TEXT NOT NULL,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (static_job_id)
                REFERENCES static_analysis_jobs (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE findings (
            id TEXT PRIMARY KEY,
            snapshot_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL
                CHECK (severity IN ('low', 'medium', 'high', 'critical')),
            confidence TEXT NOT NULL
                CHECK (confidence IN ('low', 'medium', 'high')),
            analysis_type TEXT NOT NULL
                CHECK (analysis_type IN ('static', 'dynamic')),
            claim_status TEXT NOT NULL
                CHECK (claim_status IN ('possible', 'observed')),
            why_it_matters TEXT NOT NULL,
            recommended_next_step TEXT NOT NULL,
            evidence_ids_json TEXT NOT NULL,
            source_summary_json TEXT NOT NULL,
            evidence_conflict INTEGER NOT NULL DEFAULT 0
                CHECK (evidence_conflict IN (0, 1)),
            conflict_note TEXT,
            score_contribution INTEGER NOT NULL
                CHECK (score_contribution >= 0),
            created_at TEXT NOT NULL,
            FOREIGN KEY (snapshot_id)
                REFERENCES risk_snapshots (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            UNIQUE (snapshot_id, rule_id)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE finding_reviews (
            id TEXT PRIMARY KEY,
            sample_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_set_version TEXT NOT NULL,
            evidence_fingerprint TEXT NOT NULL,
            disposition TEXT NOT NULL
                CHECK (
                    disposition IN (
                        'unreviewed', 'relevant', 'not_relevant',
                        'needs_expert', 'referred'
                    )
                ),
            note TEXT,
            reviewed_by TEXT NOT NULL,
            reviewed_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            UNIQUE (
                sample_id, rule_id, rule_set_version, evidence_fingerprint
            )
        )
        """
    )
    connection.execute(
        """
        CREATE UNIQUE INDEX idx_risk_snapshot_current
        ON risk_snapshots (sample_id)
        WHERE is_current = 1
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_risk_snapshots_sample
        ON risk_snapshots (sample_id, generated_at DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_findings_snapshot
        ON findings (snapshot_id, severity, category)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_finding_reviews_sample
        ON finding_reviews (sample_id, updated_at DESC)
        """
    )


def _migration_007(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE indicator_entities (
            id TEXT PRIMARY KEY,
            canonical_key TEXT NOT NULL UNIQUE,
            indicator_type TEXT NOT NULL,
            display_value TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            value_fingerprint TEXT,
            sensitive INTEGER NOT NULL DEFAULT 0
                CHECK (sensitive IN (0, 1)),
            lead_category TEXT NOT NULL
                CHECK (
                    lead_category IN (
                        'infrastructure', 'developer', 'communication',
                        'financial', 'campaign'
                    )
                ),
            validation_status TEXT NOT NULL
                CHECK (
                    validation_status IN (
                        'valid', 'malformed', 'private', 'placeholder',
                        'third_party_sdk'
                    )
                ),
            confidence TEXT NOT NULL
                CHECK (confidence IN ('low', 'medium', 'high')),
            first_observed_at TEXT NOT NULL,
            last_observed_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE indicator_observations (
            id TEXT PRIMARY KEY,
            indicator_id TEXT NOT NULL,
            evidence_id TEXT NOT NULL UNIQUE,
            sample_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            job_id TEXT NOT NULL,
            source_artifact_id TEXT NOT NULL,
            claim_label TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            source_paths_json TEXT NOT NULL,
            occurrence_count INTEGER NOT NULL DEFAULT 1
                CHECK (occurrence_count > 0),
            observed_at TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 1
                CHECK (is_current IN (0, 1)),
            FOREIGN KEY (indicator_id)
                REFERENCES indicator_entities (id) ON DELETE RESTRICT,
            FOREIGN KEY (evidence_id)
                REFERENCES static_evidence (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id)
                REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (case_id)
                REFERENCES cases (id) ON DELETE RESTRICT,
            FOREIGN KEY (job_id)
                REFERENCES static_analysis_jobs (id) ON DELETE RESTRICT,
            FOREIGN KEY (source_artifact_id)
                REFERENCES analysis_artifacts (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE indicator_reviews (
            id TEXT PRIMARY KEY,
            indicator_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            disposition TEXT NOT NULL
                CHECK (
                    disposition IN (
                        'unreviewed', 'relevant', 'not_relevant',
                        'false_positive', 'needs_expert', 'referred'
                    )
                ),
            note TEXT,
            reviewed_by TEXT NOT NULL,
            reviewed_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (indicator_id)
                REFERENCES indicator_entities (id) ON DELETE RESTRICT,
            FOREIGN KEY (case_id)
                REFERENCES cases (id) ON DELETE RESTRICT,
            UNIQUE (indicator_id, case_id)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_indicator_entities_group
        ON indicator_entities (
            lead_category, indicator_type, validation_status
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_indicator_observations_current
        ON indicator_observations (
            indicator_id, is_current, case_id, sample_id
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_indicator_reviews_case
        ON indicator_reviews (case_id, disposition, updated_at DESC)
        """
    )


def _migration_008(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE report_versions (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            version INTEGER NOT NULL CHECK (version > 0),
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'generating', 'completed', 'failed'
                    )
                ),
            snapshot_schema_version TEXT NOT NULL,
            source_fingerprint TEXT,
            snapshot_json TEXT,
            snapshot_sha256 TEXT,
            output_directory TEXT,
            package_sha256 TEXT,
            generated_by TEXT NOT NULL,
            error_message TEXT,
            generated_at TEXT NOT NULL,
            completed_at TEXT,
            FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE RESTRICT,
            UNIQUE (case_id, version)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE report_samples (
            report_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            PRIMARY KEY (report_id, sample_id),
            FOREIGN KEY (report_id)
                REFERENCES report_versions (id) ON DELETE RESTRICT,
            FOREIGN KEY (sample_id)
                REFERENCES samples (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE report_files (
            id TEXT PRIMARY KEY,
            report_id TEXT NOT NULL,
            file_type TEXT NOT NULL
                CHECK (
                    file_type IN (
                        'officer_pdf', 'technical_html',
                        'indicators_json', 'indicators_csv',
                        'snapshot_json', 'manifest_json',
                        'evidence_package_zip'
                    )
                ),
            filename TEXT NOT NULL,
            evidence_path TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL CHECK (file_size >= 0),
            created_at TEXT NOT NULL,
            FOREIGN KEY (report_id)
                REFERENCES report_versions (id) ON DELETE RESTRICT,
            UNIQUE (report_id, file_type)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_report_versions_case
        ON report_versions (case_id, version DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_report_samples_sample
        ON report_samples (sample_id, report_id)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_report_files_report
        ON report_files (report_id, file_type)
        """
    )


def _migration_009(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE sandbox_profiles (
            id TEXT PRIMARY KEY,
            avd_name TEXT NOT NULL UNIQUE,
            config_path TEXT NOT NULL,
            system_image TEXT,
            android_api TEXT,
            android_version TEXT,
            architecture TEXT,
            play_store_enabled INTEGER NOT NULL DEFAULT 0
                CHECK (play_store_enabled IN (0, 1)),
            is_selected INTEGER NOT NULL DEFAULT 0
                CHECK (is_selected IN (0, 1)),
            approved_at TEXT,
            clean_snapshot_name TEXT,
            clean_snapshot_verified_at TEXT,
            baseline_package_fingerprint TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE UNIQUE INDEX idx_sandbox_profile_selected
        ON sandbox_profiles (is_selected)
        WHERE is_selected = 1
        """
    )
    connection.execute(
        """
        CREATE TABLE sandbox_readiness_runs (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'checking', 'ready', 'blocked', 'failed'
                    )
                ),
            profile_id TEXT,
            installation_enabled INTEGER NOT NULL DEFAULT 0
                CHECK (installation_enabled IN (0, 1)),
            host_json TEXT NOT NULL,
            tool_versions_json TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            error_message TEXT,
            FOREIGN KEY (profile_id)
                REFERENCES sandbox_profiles (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE sandbox_readiness_checks (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            check_key TEXT NOT NULL,
            category TEXT NOT NULL
                CHECK (
                    category IN (
                        'host', 'tools', 'profile', 'isolation', 'reset'
                    )
                ),
            label TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'passed', 'warning', 'blocked', 'not_checked'
                    )
                ),
            detail TEXT NOT NULL,
            repair_guidance TEXT,
            detected_value TEXT,
            checked_at TEXT NOT NULL,
            FOREIGN KEY (run_id)
                REFERENCES sandbox_readiness_runs (id) ON DELETE RESTRICT,
            UNIQUE (run_id, check_key)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_sandbox_runs_started
        ON sandbox_readiness_runs (started_at DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_sandbox_checks_run
        ON sandbox_readiness_checks (run_id, category, check_key)
        """
    )


def _migration_010(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE dynamic_runs (
            id TEXT PRIMARY KEY,
            sample_id TEXT NOT NULL,
            sandbox_profile_id TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'queued', 'preparing', 'running', 'collecting',
                        'completed', 'partial', 'failed', 'cancelled',
                        'timed_out'
                    )
                ),
            progress INTEGER NOT NULL DEFAULT 0
                CHECK (progress BETWEEN 0 AND 100),
            message TEXT NOT NULL,
            error_code TEXT,
            error_message TEXT,
            package_name TEXT NOT NULL,
            launcher_activity TEXT,
            run_timeout_seconds INTEGER NOT NULL CHECK (run_timeout_seconds > 0),
            artifact_limit_bytes INTEGER NOT NULL CHECK (artifact_limit_bytes > 0),
            cleanup_status TEXT NOT NULL DEFAULT 'pending'
                CHECK (
                    cleanup_status IN (
                        'pending', 'restoring', 'restored', 'failed'
                    )
                ),
            environment_json TEXT NOT NULL,
            summary_json TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (sandbox_profile_id)
                REFERENCES sandbox_profiles (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE dynamic_collectors (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            collector_name TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'pending', 'running', 'completed', 'partial', 'failed'
                    )
                ),
            detail TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            FOREIGN KEY (run_id)
                REFERENCES dynamic_runs (id) ON DELETE RESTRICT,
            UNIQUE (run_id, collector_name)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE dynamic_events (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            category TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence TEXT NOT NULL
                CHECK (confidence IN ('low', 'medium', 'high')),
            claim_label TEXT NOT NULL DEFAULT 'Observed in sandbox',
            detail_json TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            FOREIGN KEY (run_id)
                REFERENCES dynamic_runs (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE dynamic_artifacts (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            filename TEXT NOT NULL,
            evidence_path TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL CHECK (file_size >= 0),
            claim_label TEXT NOT NULL DEFAULT 'Observed in sandbox',
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id)
                REFERENCES dynamic_runs (id) ON DELETE RESTRICT,
            UNIQUE (run_id, artifact_type, filename)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_dynamic_runs_sample
        ON dynamic_runs (sample_id, created_at DESC)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_dynamic_events_run
        ON dynamic_events (run_id, category, observed_at)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_dynamic_artifacts_run
        ON dynamic_artifacts (run_id, artifact_type)
        """
    )


def _migration_011(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE guided_sessions (
            id TEXT PRIMARY KEY,
            sample_id TEXT NOT NULL,
            sandbox_profile_id TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK (
                    status IN (
                        'waiting', 'starting', 'active', 'paused', 'stopping',
                        'stopped', 'timed_out', 'emergency_stopped',
                        'partial', 'failed'
                    )
                ),
            progress INTEGER NOT NULL DEFAULT 0
                CHECK (progress BETWEEN 0 AND 100),
            message TEXT NOT NULL,
            package_name TEXT NOT NULL,
            launcher_activity TEXT,
            session_timeout_seconds INTEGER NOT NULL
                CHECK (session_timeout_seconds > 0),
            synthetic_profile_json TEXT NOT NULL,
            consented_at TEXT NOT NULL,
            output_directory TEXT NOT NULL,
            latest_frame_path TEXT,
            cleanup_status TEXT NOT NULL DEFAULT 'pending'
                CHECK (
                    cleanup_status IN (
                        'pending', 'restoring', 'restored', 'failed'
                    )
                ),
            error_code TEXT,
            error_message TEXT,
            summary_json TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE RESTRICT,
            FOREIGN KEY (sandbox_profile_id)
                REFERENCES sandbox_profiles (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE guided_actions (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            action_type TEXT NOT NULL
                CHECK (
                    action_type IN (
                        'tap', 'swipe', 'back', 'home', 'synthetic_text',
                        'pause', 'resume', 'bookmark', 'note', 'stop',
                        'emergency_stop', 'synthetic_provision'
                    )
                ),
            detail_json TEXT NOT NULL,
            synthetic_value_key TEXT,
            result_status TEXT NOT NULL DEFAULT 'queued'
                CHECK (
                    result_status IN (
                        'queued', 'completed', 'rejected', 'failed'
                    )
                ),
            result_detail TEXT,
            occurred_at TEXT NOT NULL,
            completed_at TEXT,
            FOREIGN KEY (session_id)
                REFERENCES guided_sessions (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE guided_events (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            category TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence TEXT NOT NULL
                CHECK (confidence IN ('low', 'medium', 'high')),
            claim_label TEXT NOT NULL DEFAULT 'Observed in guided sandbox',
            detail_json TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            FOREIGN KEY (session_id)
                REFERENCES guided_sessions (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE guided_artifacts (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            filename TEXT NOT NULL,
            evidence_path TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL CHECK (file_size >= 0),
            claim_label TEXT NOT NULL DEFAULT 'Observed in guided sandbox',
            created_at TEXT NOT NULL,
            FOREIGN KEY (session_id)
                REFERENCES guided_sessions (id) ON DELETE RESTRICT,
            UNIQUE (session_id, artifact_type, filename)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE guided_bookmarks (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            action_id TEXT NOT NULL,
            artifact_id TEXT NOT NULL,
            title TEXT NOT NULL,
            note TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (session_id)
                REFERENCES guided_sessions (id) ON DELETE RESTRICT,
            FOREIGN KEY (action_id)
                REFERENCES guided_actions (id) ON DELETE RESTRICT,
            FOREIGN KEY (artifact_id)
                REFERENCES guided_artifacts (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_guided_sessions_sample
        ON guided_sessions (sample_id, created_at DESC)
        """
    )
    connection.execute(
        """
        CREATE UNIQUE INDEX idx_guided_sessions_single_active
        ON guided_sessions ((1))
        WHERE status IN (
            'waiting', 'starting', 'active', 'paused', 'stopping'
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_guided_actions_session
        ON guided_actions (session_id, occurred_at)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_guided_events_session
        ON guided_events (session_id, category, observed_at)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_guided_artifacts_session
        ON guided_artifacts (session_id, artifact_type)
        """
    )


def _migration_012(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE graph_nodes (
            id TEXT PRIMARY KEY,
            node_type TEXT NOT NULL
                CHECK (
                    node_type IN (
                        'case', 'sample', 'hash', 'package', 'certificate',
                        'indicator', 'finding', 'evidence'
                    )
                ),
            label TEXT NOT NULL,
            secondary_label TEXT,
            redacted INTEGER NOT NULL DEFAULT 0
                CHECK (redacted IN (0, 1)),
            metadata_json TEXT NOT NULL,
            first_observed_at TEXT NOT NULL,
            last_observed_at TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 1
                CHECK (is_current IN (0, 1)),
            generated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE graph_relationships (
            id TEXT PRIMARY KEY,
            source_node_id TEXT NOT NULL,
            target_node_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            relationship_class TEXT NOT NULL
                CHECK (relationship_class IN ('observed', 'inferred')),
            confidence TEXT NOT NULL
                CHECK (confidence IN ('low', 'medium', 'high')),
            basis TEXT NOT NULL,
            suppressed INTEGER NOT NULL DEFAULT 0
                CHECK (suppressed IN (0, 1)),
            suppression_reason TEXT,
            first_observed_at TEXT NOT NULL,
            last_observed_at TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 1
                CHECK (is_current IN (0, 1)),
            generated_at TEXT NOT NULL,
            FOREIGN KEY (source_node_id)
                REFERENCES graph_nodes (id) ON DELETE RESTRICT,
            FOREIGN KEY (target_node_id)
                REFERENCES graph_nodes (id) ON DELETE RESTRICT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE graph_relationship_sources (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL,
            source_kind TEXT NOT NULL
                CHECK (
                    source_kind IN (
                        'case_record', 'sample_record', 'static_evidence',
                        'static_artifact', 'finding_rule', 'dynamic_event',
                        'dynamic_artifact', 'guided_event', 'guided_artifact'
                    )
                ),
            source_record_id TEXT NOT NULL,
            evidence_label TEXT NOT NULL,
            artifact_id TEXT,
            local_path TEXT,
            occurred_at TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 1
                CHECK (is_current IN (0, 1)),
            FOREIGN KEY (relationship_id)
                REFERENCES graph_relationships (id) ON DELETE RESTRICT,
            UNIQUE (relationship_id, source_kind, source_record_id)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE graph_relationship_reviews (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            disposition TEXT NOT NULL
                CHECK (
                    disposition IN (
                        'unreviewed', 'confirmed', 'not_relevant',
                        'needs_expert', 'referred'
                    )
                ),
            note TEXT,
            reviewed_by TEXT NOT NULL,
            reviewed_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (relationship_id)
                REFERENCES graph_relationships (id) ON DELETE RESTRICT,
            FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE RESTRICT,
            UNIQUE (relationship_id, case_id)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_graph_nodes_current
        ON graph_nodes (is_current, node_type, last_observed_at)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_graph_relationships_current
        ON graph_relationships (
            is_current, relationship_class, confidence, last_observed_at
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_graph_relationships_source
        ON graph_relationships (source_node_id, target_node_id)
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_graph_sources_relationship
        ON graph_relationship_sources (
            relationship_id, is_current, source_kind
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX idx_graph_reviews_case
        ON graph_relationship_reviews (case_id, updated_at DESC)
        """
    )


MIGRATIONS: tuple[Migration, ...] = (
    (1, "create_audit_log", _migration_001),
    (2, "create_cases_and_samples", _migration_002),
    (3, "add_intake_evidence_fields", _migration_003),
    (4, "add_core_static_analysis", _migration_004),
    (5, "expand_advanced_static_evidence", _migration_005),
    (6, "add_findings_and_risk_review", _migration_006),
    (7, "add_indicators_and_attribution_leads", _migration_007),
    (8, "add_versioned_reports_and_exports", _migration_008),
    (9, "add_dynamic_sandbox_readiness", _migration_009),
    (10, "add_automated_dynamic_runs", _migration_010),
    (11, "add_guided_dynamic_sessions", _migration_011),
    (12, "add_evidence_graph_relationships", _migration_012),
)


def connect(database_path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def run_migrations(
    database_path: Path,
    migrations: Sequence[Migration] = MIGRATIONS,
) -> int:
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.commit()
        applied = {
            row["version"]
            for row in connection.execute(
                "SELECT version FROM schema_migrations"
            ).fetchall()
        }

        for version, name, migration in migrations:
            if version in applied:
                continue

            try:
                connection.execute("BEGIN")
                migration(connection)
                connection.execute(
                    """
                    INSERT INTO schema_migrations (version, name)
                    VALUES (?, ?)
                    """,
                    (version, name),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        row = connection.execute(
            "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
        ).fetchone()
        return int(row["version"])


def check_database(database_path: Path) -> bool:
    try:
        with connect(database_path) as connection:
            row = connection.execute("PRAGMA quick_check").fetchone()
            return bool(row and row[0] == "ok")
    except sqlite3.Error:
        return False
