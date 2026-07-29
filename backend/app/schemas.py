from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

ReadinessStatus = Literal["ready", "warning", "blocked", "not_checked"]


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: str
    version: str
    database: Literal["ready"] = "ready"
    data_directory: str


class ReadinessItem(BaseModel):
    id: str
    label: str
    status: ReadinessStatus
    detail: str


class ReadinessResponse(BaseModel):
    overall: ReadinessStatus
    checks: list[ReadinessItem]


class AuditEventRequest(BaseModel):
    action: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9_]+$")
    detail: str = Field(min_length=1, max_length=4_000)


class AuditEventResponse(BaseModel):
    recorded: Literal[True] = True


class FeatureResponse(BaseModel):
    id: str
    label: str
    route: str
    phase: int
    phase_name: str
    available: bool


class FeatureListResponse(BaseModel):
    features: list[FeatureResponse]


CaseStatus = Literal["active", "archived"]
AnalysisStepStatus = Literal[
    "not_started", "queued", "running", "partial", "completed", "failed"
]
OverallAnalysisStatus = Literal[
    "not_started", "in_progress", "needs_review", "completed"
]
ReportStatus = Literal["not_available", "available", "outdated", "failed"]
EvidenceStatus = Literal["not_created", "available", "missing"]


class CaseSummaryResponse(BaseModel):
    id: str
    case_number: str
    title: str
    officer_name: str
    agency_unit: str | None
    case_status: CaseStatus
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None
    sample_count: int
    primary_apk_filename: str | None
    primary_sha256: str | None
    static_status: AnalysisStepStatus
    dynamic_status: AnalysisStepStatus
    report_status: ReportStatus
    overall_analysis_status: OverallAnalysisStatus
    evidence_status: EvidenceStatus


class CaseSampleResponse(BaseModel):
    id: str
    apk_filename: str
    sha256: str
    static_status: AnalysisStepStatus
    dynamic_status: AnalysisStepStatus
    report_status: ReportStatus
    created_at: datetime


class CaseDetailResponse(CaseSummaryResponse):
    samples: list[CaseSampleResponse]


class CaseDashboardCountsResponse(BaseModel):
    active: int
    in_progress: int
    needs_review: int
    archived: int


class CaseListResponse(BaseModel):
    items: list[CaseSummaryResponse]
    total: int
    page: int
    page_size: int
    counts: CaseDashboardCountsResponse
    sandbox_state: Literal["not_checked", "ready", "blocked", "failed"]
    sandbox_installation_enabled: bool


class IntakeAttachmentRequest(BaseModel):
    path: str = Field(min_length=1, max_length=32_000)
    source_description: str = Field(min_length=1, max_length=500)

    @field_validator("path", "source_description")
    @classmethod
    def reject_blank_values(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Value must contain non-whitespace characters.")
        return value


class IntakeCreateRequest(BaseModel):
    case_number: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    officer_name: str = Field(min_length=1, max_length=150)
    agency_unit: str | None = Field(default=None, max_length=200)
    source_description: str = Field(min_length=1, max_length=1_000)
    case_notes: str | None = Field(default=None, max_length=4_000)
    legal_authorization: str | None = Field(default=None, max_length=1_000)
    collection_timezone: str = Field(min_length=1, max_length=100)
    apk_path: str = Field(min_length=1, max_length=32_000)
    attachments: list[IntakeAttachmentRequest] = Field(
        default_factory=list, max_length=20
    )

    @field_validator(
        "case_number",
        "title",
        "officer_name",
        "source_description",
        "collection_timezone",
        "apk_path",
    )
    @classmethod
    def reject_blank_values(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Value must contain non-whitespace characters.")
        return value


class IntakeResultResponse(BaseModel):
    case_id: str
    sample_id: str
    case_number: str
    sha256: str


IntakeJobStatus = Literal[
    "queued",
    "validating",
    "copying",
    "validating_apk",
    "verifying",
    "committing",
    "completed",
    "failed",
    "cancelled",
    "duplicate",
]


class IntakeJobResponse(BaseModel):
    id: str
    status: IntakeJobStatus
    progress: int = Field(ge=0, le=100)
    message: str
    error_code: str | None = None
    existing_case_id: str | None = None
    result: IntakeResultResponse | None = None


StaticJobStatus = Literal[
    "queued",
    "running",
    "partial",
    "completed",
    "failed",
    "cancelled",
]


class StaticJobResponse(BaseModel):
    id: str
    sample_id: str
    status: StaticJobStatus
    progress: int = Field(ge=0, le=100)
    message: str
    error_code: str | None
    partial_reason: str | None
    tool_name: str
    tool_version: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    result: dict[str, Any] | None


class StaticSampleResponse(BaseModel):
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    apk_filename: str
    sha256: str
    file_size: int | None
    static_status: AnalysisStepStatus
    latest_job: StaticJobResponse | None


class StaticSampleListResponse(BaseModel):
    samples: list[StaticSampleResponse]


RiskLevel = Literal[
    "low", "medium", "high", "critical", "needs_expert_review"
]
FindingSeverity = Literal["low", "medium", "high", "critical"]
FindingConfidence = Literal["low", "medium", "high"]
FindingDisposition = Literal[
    "unreviewed",
    "relevant",
    "not_relevant",
    "needs_expert",
    "referred",
]


class FindingSourceResponse(BaseModel):
    evidence_id: str
    display_name: str
    value_summary: str
    claim_label: str
    tool_name: str
    tool_version: str
    artifact_id: str
    artifact_type: str
    artifact_sha256: str


class FindingReviewResponse(BaseModel):
    disposition: FindingDisposition
    note: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    updated_at: datetime | None


class FindingResponse(BaseModel):
    id: str
    rule_id: str
    category: str
    title: str
    severity: FindingSeverity
    confidence: FindingConfidence
    analysis_type: Literal["static", "dynamic"]
    claim_status: Literal["possible", "observed"]
    why_it_matters: str
    recommended_next_step: str
    evidence_ids: list[str]
    sources: list[FindingSourceResponse]
    evidence_conflict: bool
    conflict_note: str | None
    score_contribution: int = Field(ge=0)
    review: FindingReviewResponse


class RiskSnapshotResponse(BaseModel):
    id: str
    static_job_id: str
    rule_set_version: str
    evidence_fingerprint: str
    overall_risk: RiskLevel
    risk_points: int = Field(ge=0)
    coverage_status: Literal["complete", "partial"]
    coverage_note: str | None
    explanation: list[str]
    generated_at: datetime
    findings: list[FindingResponse]


class FindingSampleResponse(BaseModel):
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    case_status: CaseStatus
    apk_filename: str
    sha256: str
    file_size: int | None
    static_status: AnalysisStepStatus
    latest_job_status: StaticJobStatus | None
    snapshot_stale: bool
    snapshot: RiskSnapshotResponse | None


class FindingSampleListResponse(BaseModel):
    samples: list[FindingSampleResponse]


class FindingReviewRequest(BaseModel):
    disposition: FindingDisposition
    note: str | None = Field(default=None, max_length=2_000)


IndicatorType = Literal[
    "hash",
    "domain",
    "ip_address",
    "url",
    "certificate",
    "email",
    "phone",
    "account",
    "payment_id",
    "cryptocurrency_wallet",
    "network_port",
    "secret",
]
LeadCategory = Literal[
    "infrastructure", "developer", "communication", "financial", "campaign"
]
IndicatorValidationStatus = Literal[
    "valid", "malformed", "private", "placeholder", "third_party_sdk"
]
IndicatorDisposition = Literal[
    "unreviewed",
    "relevant",
    "not_relevant",
    "false_positive",
    "needs_expert",
    "referred",
]


class IndicatorRelatedFindingResponse(BaseModel):
    id: str
    sample_id: str
    title: str
    severity: FindingSeverity


class IndicatorObservationResponse(BaseModel):
    id: str
    evidence_id: str
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    case_status: CaseStatus
    apk_filename: str
    job_id: str
    source_artifact_id: str
    artifact_type: str
    artifact_sha256: str
    claim_label: str
    tool_name: str
    tool_version: str
    source_paths: list[str]
    occurrence_count: int = Field(ge=1)
    observed_at: datetime
    related_findings: list[IndicatorRelatedFindingResponse]


class IndicatorReviewResponse(BaseModel):
    case_id: str
    case_number: str
    disposition: IndicatorDisposition
    note: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    updated_at: datetime | None


class IndicatorResponse(BaseModel):
    id: str
    indicator_type: IndicatorType
    display_value: str
    sensitive: bool
    value_fingerprint: str | None
    lead_category: LeadCategory
    validation_status: IndicatorValidationStatus
    confidence: FindingConfidence
    first_observed_at: datetime
    last_observed_at: datetime
    sample_count: int = Field(ge=1)
    case_count: int = Field(ge=1)
    external_identity_status: Literal[
        "requires_legal_process", "not_applicable"
    ]
    attribution_statement: str
    observations: list[IndicatorObservationResponse]
    reviews: list[IndicatorReviewResponse]


class IndicatorSampleResponse(BaseModel):
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    case_status: CaseStatus
    apk_filename: str
    indicator_count: int = Field(ge=0)


class IndicatorSummaryResponse(BaseModel):
    indicator_count: int = Field(ge=0)
    needs_review_count: int = Field(ge=0)
    correlated_count: int = Field(ge=0)
    flagged_count: int = Field(ge=0)


class IndicatorWorkspaceResponse(BaseModel):
    indicators: list[IndicatorResponse]
    samples: list[IndicatorSampleResponse]
    summary: IndicatorSummaryResponse


class IndicatorReviewRequest(BaseModel):
    case_id: str = Field(min_length=1, max_length=100)
    disposition: IndicatorDisposition
    note: str | None = Field(default=None, max_length=2_000)


ReportAvailability = Literal[
    "available", "outdated", "superseded", "failed", "generating"
]


class ReportFileResponse(BaseModel):
    id: str
    file_type: Literal[
        "officer_pdf",
        "technical_html",
        "indicators_json",
        "indicators_csv",
        "snapshot_json",
        "manifest_json",
        "evidence_package_zip",
    ]
    filename: str
    local_path: str
    mime_type: str
    sha256: str
    file_size: int = Field(ge=0)


class ReportVersionResponse(BaseModel):
    id: str
    case_id: str
    version: int = Field(ge=1)
    status: Literal["generating", "completed", "failed"]
    availability: ReportAvailability
    snapshot_schema_version: str
    source_fingerprint: str | None
    snapshot_sha256: str | None
    package_sha256: str | None
    generated_by: str
    error_message: str | None
    generated_at: datetime
    completed_at: datetime | None
    sample_ids: list[str]
    files: list[ReportFileResponse]


class ReportSampleResponse(BaseModel):
    sample_id: str
    apk_filename: str
    sha256: str
    static_status: AnalysisStepStatus
    dynamic_status: AnalysisStepStatus
    report_status: ReportStatus


class ReportCaseResponse(BaseModel):
    case_id: str
    case_number: str
    case_title: str
    case_status: CaseStatus
    officer_name: str
    evidence_available: bool
    samples: list[ReportSampleResponse]
    reports: list[ReportVersionResponse]


class ReportSummaryResponse(BaseModel):
    case_count: int = Field(ge=0)
    report_version_count: int = Field(ge=0)
    outdated_count: int = Field(ge=0)
    ready_case_count: int = Field(ge=0)


class ReportWorkspaceResponse(BaseModel):
    cases: list[ReportCaseResponse]
    summary: ReportSummaryResponse


class ReportGenerateRequest(BaseModel):
    sample_ids: list[str] = Field(min_length=1, max_length=100)

    @field_validator("sample_ids")
    @classmethod
    def reject_duplicate_samples(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("Sample IDs must not be blank.")
        if len(value) != len(set(value)):
            raise ValueError("Sample IDs must not contain duplicates.")
        return value


SandboxCheckStatus = Literal[
    "passed", "warning", "blocked", "not_checked"
]
SandboxState = Literal[
    "not_checked", "checking", "ready", "blocked", "failed", "repairing"
]


class SandboxCheckResponse(BaseModel):
    key: str
    category: Literal["host", "tools", "profile", "isolation", "reset"]
    label: str
    status: SandboxCheckStatus
    detail: str
    repair_guidance: str | None
    detected_value: str | None
    checked_at: datetime | None = None


class SandboxProfileCandidateResponse(BaseModel):
    avd_name: str
    config_path: str
    system_image: str | None
    android_api: str | None
    android_version: str | None
    architecture: str | None
    play_store_enabled: bool


class SandboxProfileResponse(SandboxProfileCandidateResponse):
    id: str
    selected: bool
    approved_at: datetime | None
    clean_snapshot_name: str | None
    clean_snapshot_verified_at: datetime | None


class SandboxSummaryResponse(BaseModel):
    passed: int = Field(ge=0)
    warning: int = Field(ge=0)
    blocked: int = Field(ge=0)
    not_checked: int = Field(ge=0)


class SandboxWorkspaceResponse(BaseModel):
    state: SandboxState
    installation_enabled: bool
    last_checked_at: datetime | None
    host: dict[str, Any]
    tool_versions: dict[str, str | None]
    checks: list[SandboxCheckResponse]
    profiles: list[SandboxProfileCandidateResponse]
    selected_profile: SandboxProfileResponse | None
    summary: SandboxSummaryResponse


class SandboxProfileSelectRequest(BaseModel):
    avd_name: str = Field(
        min_length=1,
        max_length=80,
        pattern=r"^[A-Za-z0-9._-]+$",
    )


class SandboxResetJobResponse(BaseModel):
    id: str
    status: Literal["queued", "running", "completed", "failed", "cancelled"]
    progress: int = Field(ge=0, le=100)
    message: str
    error_message: str | None
    created_at: datetime
    completed_at: datetime | None


class DynamicCollectorResponse(BaseModel):
    name: str
    status: Literal["pending", "running", "completed", "partial", "failed"]
    detail: str
    started_at: datetime | None
    completed_at: datetime | None


class DynamicEventResponse(BaseModel):
    id: str
    event_type: str
    category: str
    source: str
    confidence: Literal["low", "medium", "high"]
    claim_label: Literal["Observed in sandbox"]
    detail: dict[str, Any]
    observed_at: datetime


class DynamicArtifactResponse(BaseModel):
    id: str
    artifact_type: str
    filename: str
    local_path: str
    mime_type: str
    sha256: str
    file_size: int = Field(ge=0)
    claim_label: Literal["Observed in sandbox"]
    created_at: datetime


class DynamicRunResponse(BaseModel):
    id: str
    sample_id: str
    status: Literal[
        "queued",
        "preparing",
        "running",
        "collecting",
        "completed",
        "partial",
        "failed",
        "cancelled",
        "timed_out",
    ]
    progress: int = Field(ge=0, le=100)
    message: str
    error_code: str | None
    error_message: str | None
    package_name: str
    launcher_activity: str | None
    run_timeout_seconds: int = Field(gt=0)
    artifact_limit_bytes: int = Field(gt=0)
    cleanup_status: Literal["pending", "restoring", "restored", "failed"]
    environment: dict[str, Any]
    summary: dict[str, Any] | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    collectors: list[DynamicCollectorResponse]
    events: list[DynamicEventResponse]
    artifacts: list[DynamicArtifactResponse]


class DynamicSampleResponse(BaseModel):
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    apk_filename: str
    sha256: str
    static_status: AnalysisStepStatus
    dynamic_status: AnalysisStepStatus
    runs: list[DynamicRunResponse]


class DynamicWorkspaceSummaryResponse(BaseModel):
    sample_count: int = Field(ge=0)
    run_count: int = Field(ge=0)
    active_count: int = Field(ge=0)
    observed_event_count: int = Field(ge=0)


class DynamicWorkspaceResponse(BaseModel):
    sandbox_state: SandboxState
    installation_enabled: bool
    samples: list[DynamicSampleResponse]
    summary: DynamicWorkspaceSummaryResponse


class GuidedSessionCreate(BaseModel):
    consented: bool


class GuidedActionCreate(BaseModel):
    action_type: Literal[
        "tap",
        "swipe",
        "back",
        "home",
        "synthetic_text",
        "pause",
        "resume",
        "bookmark",
        "note",
        "stop",
        "emergency_stop",
    ]
    x: float | None = Field(default=None, ge=0, le=1)
    y: float | None = Field(default=None, ge=0, le=1)
    start_x: float | None = Field(default=None, ge=0, le=1)
    start_y: float | None = Field(default=None, ge=0, le=1)
    end_x: float | None = Field(default=None, ge=0, le=1)
    end_y: float | None = Field(default=None, ge=0, le=1)
    duration_ms: int | None = Field(default=None, ge=100, le=2000)
    synthetic_value_key: Literal[
        "test_name",
        "test_email",
        "test_phone",
        "test_password",
        "test_message",
    ] | None = None
    title: str | None = Field(default=None, max_length=120)
    note: str | None = Field(default=None, max_length=1000)


class GuidedActionResponse(BaseModel):
    id: str
    action_type: str
    detail: dict[str, Any]
    synthetic_value_key: str | None
    result_status: Literal["queued", "completed", "rejected", "failed"]
    result_detail: str | None
    occurred_at: datetime
    completed_at: datetime | None


class GuidedEventResponse(BaseModel):
    id: str
    event_type: str
    category: str
    source: str
    confidence: Literal["low", "medium", "high"]
    claim_label: Literal["Observed in guided sandbox"]
    detail: dict[str, Any]
    observed_at: datetime


class GuidedArtifactResponse(BaseModel):
    id: str
    artifact_type: str
    filename: str
    local_path: str
    mime_type: str
    sha256: str
    file_size: int = Field(ge=0)
    claim_label: Literal["Observed in guided sandbox"]
    created_at: datetime


class GuidedBookmarkResponse(BaseModel):
    id: str
    action_id: str
    artifact_id: str
    title: str
    note: str | None
    created_at: datetime


class GuidedSessionResponse(BaseModel):
    id: str
    sample_id: str
    status: Literal[
        "waiting",
        "starting",
        "active",
        "paused",
        "stopping",
        "stopped",
        "timed_out",
        "emergency_stopped",
        "partial",
        "failed",
    ]
    progress: int = Field(ge=0, le=100)
    message: str
    package_name: str
    launcher_activity: str | None
    session_timeout_seconds: int = Field(gt=0)
    synthetic_profile: dict[str, Any]
    consented_at: datetime
    cleanup_status: Literal["pending", "restoring", "restored", "failed"]
    error_code: str | None
    error_message: str | None
    summary: dict[str, Any] | None
    frame_available: bool
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    actions: list[GuidedActionResponse]
    events: list[GuidedEventResponse]
    artifacts: list[GuidedArtifactResponse]
    bookmarks: list[GuidedBookmarkResponse]


class GuidedSampleResponse(BaseModel):
    sample_id: str
    case_id: str
    case_number: str
    case_title: str
    apk_filename: str
    sha256: str
    static_status: AnalysisStepStatus
    dynamic_status: AnalysisStepStatus
    sessions: list[GuidedSessionResponse]


class GuidedWorkspaceSummaryResponse(BaseModel):
    sample_count: int = Field(ge=0)
    session_count: int = Field(ge=0)
    active_count: int = Field(ge=0)
    action_count: int = Field(ge=0)
    bookmark_count: int = Field(ge=0)


class GuidedWorkspaceResponse(BaseModel):
    sandbox_state: SandboxState
    installation_enabled: bool
    samples: list[GuidedSampleResponse]
    summary: GuidedWorkspaceSummaryResponse


GraphNodeType = Literal[
    "case",
    "sample",
    "hash",
    "package",
    "certificate",
    "indicator",
    "finding",
    "evidence",
]
GraphRelationshipClass = Literal["observed", "inferred"]
GraphReviewDisposition = Literal[
    "unreviewed",
    "confirmed",
    "not_relevant",
    "needs_expert",
    "referred",
]


class GraphNodeResponse(BaseModel):
    id: str
    node_type: GraphNodeType
    label: str
    secondary_label: str | None
    redacted: bool
    metadata: dict[str, Any]
    first_observed_at: datetime
    last_observed_at: datetime


class GraphRelationshipSourceResponse(BaseModel):
    id: str
    source_kind: Literal[
        "case_record",
        "sample_record",
        "static_evidence",
        "static_artifact",
        "finding_rule",
        "dynamic_event",
        "dynamic_artifact",
        "guided_event",
        "guided_artifact",
    ]
    source_family: Literal["case", "static", "dynamic", "guided"]
    source_record_id: str
    evidence_label: str
    artifact_id: str | None
    local_path: str | None
    occurred_at: datetime
    detail: dict[str, Any]


class GraphRelationshipReviewResponse(BaseModel):
    case_id: str
    case_number: str
    disposition: GraphReviewDisposition
    note: str | None
    reviewed_by: str
    reviewed_at: datetime
    updated_at: datetime


class GraphRelationshipResponse(BaseModel):
    id: str
    source_node_id: str
    target_node_id: str
    relationship_type: str
    relationship_class: GraphRelationshipClass
    confidence: FindingConfidence
    basis: str
    suppressed: bool
    suppression_reason: str | None
    first_observed_at: datetime
    last_observed_at: datetime
    sources: list[GraphRelationshipSourceResponse]
    reviews: list[GraphRelationshipReviewResponse]


class GraphCaseResponse(BaseModel):
    id: str
    case_number: str
    title: str
    case_status: CaseStatus


class GraphSummaryResponse(BaseModel):
    node_count: int = Field(ge=0)
    relationship_count: int = Field(ge=0)
    observed_count: int = Field(ge=0)
    inferred_count: int = Field(ge=0)
    suppressed_count: int = Field(ge=0)
    redacted_node_count: int = Field(ge=0)


class GraphWorkspaceResponse(BaseModel):
    generated_at: datetime
    nodes: list[GraphNodeResponse]
    relationships: list[GraphRelationshipResponse]
    cases: list[GraphCaseResponse]
    summary: GraphSummaryResponse
    guardrail: str


class GraphRelationshipReviewRequest(BaseModel):
    case_id: str = Field(min_length=1, max_length=100)
    disposition: GraphReviewDisposition
    note: str | None = Field(default=None, max_length=2_000)
