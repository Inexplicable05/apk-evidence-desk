from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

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
