from __future__ import annotations

import argparse
import shutil
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from importlib.metadata import PackageNotFoundError, version
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from .audit import record_event
from .cases import (
    CaseNotFoundError,
    CaseQuery,
    case_dashboard_counts,
    get_case,
    list_cases,
    set_case_archived,
)
from .config import Settings
from .db import check_database, run_migrations
from .dynamic import (
    DynamicArtifactIntegrityError,
    DynamicArtifactNotFoundError,
    DynamicRunError,
    DynamicRunManager,
    DynamicRunNotFoundError,
    DynamicSampleNotFoundError,
    dynamic_artifact,
    get_dynamic_run,
    list_dynamic_workspace,
)
from .features import FEATURES
from .guided import (
    GuidedArtifactIntegrityError,
    GuidedArtifactNotFoundError,
    GuidedSessionError,
    GuidedSessionManager,
    GuidedSessionNotFoundError,
    get_guided_session,
    guided_artifact,
    guided_frame,
    list_guided_workspace,
)
from .graph import (
    GraphRelationshipNotFoundError,
    GraphReviewError,
    list_graph,
    review_relationship,
)
from .findings import (
    FindingNotFoundError,
    FindingRecalculationError,
    FindingReviewError,
    list_finding_samples,
    recalculate_sample,
    review_finding,
)
from .intake import (
    IntakeAttachment,
    IntakeJob,
    IntakeManager,
    IntakeRequest,
    recover_stale_intakes,
)
from .indicators import (
    IndicatorNotFoundError,
    IndicatorReviewError,
    list_indicators,
    review_indicator,
)
from .schemas import (
    AuditEventRequest,
    AuditEventResponse,
    CaseDetailResponse,
    CaseListResponse,
    FeatureListResponse,
    DynamicRunResponse,
    DynamicWorkspaceResponse,
    FindingReviewRequest,
    FindingReviewResponse,
    FindingSampleListResponse,
    HealthResponse,
    GuidedActionCreate,
    GuidedSessionCreate,
    GuidedSessionResponse,
    GuidedWorkspaceResponse,
    GraphRelationshipReviewRequest,
    GraphRelationshipReviewResponse,
    GraphWorkspaceResponse,
    IndicatorReviewRequest,
    IndicatorReviewResponse,
    IndicatorWorkspaceResponse,
    IntakeCreateRequest,
    IntakeJobResponse,
    IntakeResultResponse,
    ReadinessItem,
    ReadinessResponse,
    ReportGenerateRequest,
    ReportVersionResponse,
    ReportWorkspaceResponse,
    RiskSnapshotResponse,
    SandboxProfileSelectRequest,
    SandboxResetJobResponse,
    SandboxWorkspaceResponse,
    StaticJobResponse,
    StaticSampleListResponse,
)
from .reports import (
    ReportGenerationError,
    ReportIntegrityError,
    ReportNotFoundError,
    generate_report,
    list_report_cases,
    report_file,
)
from .sandbox import (
    SandboxError,
    SandboxProfileNotFoundError,
    SandboxResetManager,
    sandbox_workspace,
    scan_sandbox,
    select_profile,
)
from .static_analysis import (
    StaticAnalysisError,
    StaticAnalysisManager,
    StaticJobNotFoundError,
    StaticSampleNotFoundError,
    get_static_job,
    list_static_samples,
)


def create_app(settings: Settings | None = None) -> FastAPI:
    current_settings = settings or Settings.from_environment()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        current_settings.ensure_directories()
        schema_version = run_migrations(current_settings.database_path)
        recover_stale_intakes(current_settings.evidence_directory)
        application.state.settings = current_settings
        application.state.schema_version = schema_version
        application.state.intake_manager = IntakeManager(current_settings)
        application.state.static_manager = StaticAnalysisManager(
            current_settings
        )
        application.state.sandbox_reset_manager = SandboxResetManager(
            current_settings
        )
        application.state.dynamic_run_manager = DynamicRunManager(
            current_settings
        )
        application.state.guided_session_manager = GuidedSessionManager(
            current_settings
        )
        record_event(
            current_settings.database_path,
            "service_started",
            f"schema_version={schema_version}",
        )
        yield
        application.state.guided_session_manager.shutdown()
        application.state.dynamic_run_manager.shutdown()
        application.state.static_manager.shutdown()
        application.state.intake_manager.shutdown()
        application.state.sandbox_reset_manager.shutdown()
        record_event(
            current_settings.database_path,
            "service_stopped",
            "graceful_shutdown",
        )

    application = FastAPI(
        title="APK Evidence Desk Local Service",
        version=current_settings.service_version,
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "null",
        ],
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type", "Accept"],
    )

    @application.middleware("http")
    async def attach_request_id(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    @application.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exception: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "The request was not valid.",
                    "request_id": request.state.request_id,
                    "details": jsonable_encoder(exception.errors()),
                }
            },
        )

    @application.exception_handler(HTTPException)
    async def http_error_handler(
        request: Request, exception: HTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exception.status_code,
            content={
                "error": {
                    "code": "not_found"
                    if exception.status_code == 404
                    else "request_error",
                    "message": str(exception.detail),
                    "request_id": request.state.request_id,
                }
            },
        )

    @application.exception_handler(Exception)
    async def unexpected_error_handler(
        request: Request, exception: Exception
    ) -> JSONResponse:
        try:
            record_event(
                current_settings.database_path,
                "service_error",
                f"{type(exception).__name__}: {exception}",
            )
        except sqlite3.Error:
            pass
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": "The local service could not complete the request.",
                    "request_id": request.state.request_id,
                }
            },
        )

    @application.get("/api/v1/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        if not check_database(current_settings.database_path):
            raise RuntimeError("Database health check failed.")
        return HealthResponse(
            service="APK Evidence Desk Local Service",
            version=current_settings.service_version,
            data_directory=str(current_settings.data_directory),
        )

    @application.get("/api/v1/readiness", response_model=ReadinessResponse)
    def readiness() -> ReadinessResponse:
        database_ready = check_database(current_settings.database_path)
        evidence_ready = (
            current_settings.evidence_directory.exists()
            and current_settings.evidence_directory.is_dir()
        )
        try:
            androguard_version = version("androguard")
        except PackageNotFoundError:
            androguard_version = None
        apksigner_path = shutil.which("apksigner")
        if not androguard_version:
            analysis_status = "blocked"
            analysis_detail = "Androguard is not installed."
        elif not apksigner_path:
            analysis_status = "warning"
            analysis_detail = (
                f"Androguard {androguard_version} is ready. apksigner is "
                "unavailable, so signature integrity checks will be partial."
            )
        else:
            analysis_status = "ready"
            analysis_detail = (
                f"Androguard {androguard_version} and apksigner are ready."
            )
        checks = [
            ReadinessItem(
                id="local-service",
                label="Local service",
                status="ready",
                detail="Available on this computer only.",
            ),
            ReadinessItem(
                id="database",
                label="Case database",
                status="ready" if database_ready else "blocked",
                detail=(
                    "SQLite storage is available."
                    if database_ready
                    else "SQLite storage failed its integrity check."
                ),
            ),
            ReadinessItem(
                id="evidence-storage",
                label="Evidence storage",
                status="ready" if evidence_ready else "blocked",
                detail=(
                    "Local evidence directory is available."
                    if evidence_ready
                    else "Local evidence directory is unavailable."
                ),
            ),
            ReadinessItem(
                id="analysis-tools",
                label="Analysis tools",
                status=analysis_status,
                detail=analysis_detail,
            ),
        ]
        overall = (
            "blocked"
            if any(item.status == "blocked" for item in checks)
            else "ready"
        )
        return ReadinessResponse(overall=overall, checks=checks)

    @application.get("/api/v1/config/features", response_model=FeatureListResponse)
    def feature_list() -> FeatureListResponse:
        return FeatureListResponse(features=list(FEATURES))

    @application.get(
        "/api/v1/sandbox",
        response_model=SandboxWorkspaceResponse,
    )
    def sandbox_status() -> SandboxWorkspaceResponse:
        return SandboxWorkspaceResponse(
            **sandbox_workspace(current_settings.database_path)
        )

    @application.post(
        "/api/v1/sandbox/checks",
        response_model=SandboxWorkspaceResponse,
    )
    def check_sandbox() -> SandboxWorkspaceResponse:
        return SandboxWorkspaceResponse(**scan_sandbox(current_settings))

    @application.post(
        "/api/v1/sandbox/profiles/select",
        response_model=SandboxWorkspaceResponse,
    )
    def approve_sandbox_profile(
        payload: SandboxProfileSelectRequest,
    ) -> SandboxWorkspaceResponse:
        try:
            select_profile(current_settings, payload.avd_name)
            return SandboxWorkspaceResponse(**scan_sandbox(current_settings))
        except SandboxProfileNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The selected Android emulator profile was not found.",
            ) from error
        except SandboxError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.post(
        "/api/v1/sandbox/reset",
        response_model=SandboxResetJobResponse,
        status_code=202,
    )
    def reset_sandbox() -> SandboxResetJobResponse:
        return SandboxResetJobResponse(
            **application.state.sandbox_reset_manager.create()
        )

    @application.get(
        "/api/v1/sandbox/reset/{job_id}",
        response_model=SandboxResetJobResponse,
    )
    def sandbox_reset_status(job_id: str) -> SandboxResetJobResponse:
        try:
            return SandboxResetJobResponse(
                **application.state.sandbox_reset_manager.get(job_id)
            )
        except KeyError as error:
            raise HTTPException(
                status_code=404,
                detail="The sandbox reset job was not found.",
            ) from error

    @application.delete(
        "/api/v1/sandbox/reset/{job_id}",
        response_model=SandboxResetJobResponse,
    )
    def cancel_sandbox_reset(job_id: str) -> SandboxResetJobResponse:
        try:
            return SandboxResetJobResponse(
                **application.state.sandbox_reset_manager.cancel(job_id)
            )
        except KeyError as error:
            raise HTTPException(
                status_code=404,
                detail="The sandbox reset job was not found.",
            ) from error

    @application.get(
        "/api/v1/dynamic-runs",
        response_model=DynamicWorkspaceResponse,
    )
    def dynamic_workspace() -> DynamicWorkspaceResponse:
        return DynamicWorkspaceResponse(
            **list_dynamic_workspace(current_settings)
        )

    @application.post(
        "/api/v1/dynamic-runs/samples/{sample_id}",
        response_model=DynamicRunResponse,
        status_code=202,
    )
    def create_dynamic_run(sample_id: str) -> DynamicRunResponse:
        try:
            return DynamicRunResponse(
                **application.state.dynamic_run_manager.create(sample_id)
            )
        except DynamicSampleNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested APK sample was not found.",
            ) from error
        except DynamicRunError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get(
        "/api/v1/dynamic-runs/{run_id}",
        response_model=DynamicRunResponse,
    )
    def dynamic_run_status(run_id: str) -> DynamicRunResponse:
        try:
            return DynamicRunResponse(
                **get_dynamic_run(current_settings.database_path, run_id)
            )
        except DynamicRunNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested dynamic run was not found.",
            ) from error

    @application.delete(
        "/api/v1/dynamic-runs/{run_id}",
        response_model=DynamicRunResponse,
    )
    def cancel_dynamic_run(run_id: str) -> DynamicRunResponse:
        try:
            return DynamicRunResponse(
                **application.state.dynamic_run_manager.cancel(run_id)
            )
        except DynamicRunNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested dynamic run was not found.",
            ) from error

    @application.get("/api/v1/dynamic-artifacts/{artifact_id}")
    def download_dynamic_artifact(artifact_id: str) -> FileResponse:
        try:
            path, mime_type, filename = dynamic_artifact(
                current_settings.database_path,
                artifact_id,
            )
        except DynamicArtifactNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The dynamic artifact was not found.",
            ) from error
        except DynamicArtifactIntegrityError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return FileResponse(path, media_type=mime_type, filename=filename)

    @application.get(
        "/api/v1/guided-sessions",
        response_model=GuidedWorkspaceResponse,
    )
    def guided_workspace() -> GuidedWorkspaceResponse:
        return GuidedWorkspaceResponse(
            **list_guided_workspace(current_settings)
        )

    @application.post(
        "/api/v1/guided-sessions/samples/{sample_id}",
        response_model=GuidedSessionResponse,
        status_code=202,
    )
    def create_guided_session(
        sample_id: str,
        payload: GuidedSessionCreate,
    ) -> GuidedSessionResponse:
        try:
            return GuidedSessionResponse(
                **application.state.guided_session_manager.create(
                    sample_id,
                    payload.consented,
                )
            )
        except DynamicSampleNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested APK sample was not found.",
            ) from error
        except (DynamicRunError, GuidedSessionError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get(
        "/api/v1/guided-sessions/{session_id}",
        response_model=GuidedSessionResponse,
    )
    def guided_session_status(session_id: str) -> GuidedSessionResponse:
        try:
            return GuidedSessionResponse(
                **get_guided_session(
                    current_settings.database_path,
                    session_id,
                )
            )
        except GuidedSessionNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The guided session was not found.",
            ) from error

    @application.post(
        "/api/v1/guided-sessions/{session_id}/actions",
        response_model=GuidedSessionResponse,
    )
    def guided_session_action(
        session_id: str,
        payload: GuidedActionCreate,
    ) -> GuidedSessionResponse:
        detail = payload.model_dump(
            exclude={"action_type", "synthetic_value_key"},
            exclude_none=True,
        )
        try:
            return GuidedSessionResponse(
                **application.state.guided_session_manager.action(
                    session_id,
                    payload.action_type,
                    detail,
                    payload.synthetic_value_key,
                )
            )
        except GuidedSessionNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The guided session was not found.",
            ) from error
        except GuidedSessionError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get("/api/v1/guided-sessions/{session_id}/frame")
    def guided_session_frame(session_id: str) -> FileResponse:
        try:
            path = guided_frame(current_settings.database_path, session_id)
        except GuidedSessionNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The guided session was not found.",
            ) from error
        except GuidedArtifactNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="A live sandbox frame is not available yet.",
            ) from error
        return FileResponse(
            path,
            media_type="image/png",
            headers={"Cache-Control": "no-store, max-age=0"},
        )

    @application.get("/api/v1/guided-artifacts/{artifact_id}")
    def download_guided_artifact(artifact_id: str) -> FileResponse:
        try:
            path, mime_type, filename = guided_artifact(
                current_settings.database_path,
                artifact_id,
            )
        except GuidedArtifactNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The guided artifact was not found.",
            ) from error
        except GuidedArtifactIntegrityError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return FileResponse(path, media_type=mime_type, filename=filename)

    @application.get(
        "/api/v1/evidence-graph",
        response_model=GraphWorkspaceResponse,
    )
    def evidence_graph(
        case_id: str | None = Query(default=None),
        source: Literal[
            "all", "case", "static", "dynamic", "guided"
        ] = Query(default="all"),
        confidence: Literal[
            "all", "low", "medium", "high"
        ] = Query(default="all"),
        observed_from: datetime | None = Query(default=None),
        observed_to: datetime | None = Query(default=None),
        include_archived: bool = Query(default=False),
        include_suppressed: bool = Query(default=False),
    ) -> GraphWorkspaceResponse:
        return GraphWorkspaceResponse(
            **list_graph(
                current_settings.database_path,
                case_id=case_id,
                source=source,
                confidence=confidence,
                observed_from=observed_from,
                observed_to=observed_to,
                include_archived=include_archived,
                include_suppressed=include_suppressed,
            )
        )

    @application.put(
        "/api/v1/evidence-graph/relationships/{relationship_id}/review",
        response_model=GraphRelationshipReviewResponse,
    )
    def review_graph_relationship(
        relationship_id: str,
        payload: GraphRelationshipReviewRequest,
    ) -> GraphRelationshipReviewResponse:
        try:
            return GraphRelationshipReviewResponse(
                **review_relationship(
                    current_settings.database_path,
                    relationship_id,
                    payload.case_id,
                    payload.disposition,
                    payload.note,
                )
            )
        except GraphRelationshipNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The evidence relationship was not found.",
            ) from error
        except GraphReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get("/api/v1/cases", response_model=CaseListResponse)
    def case_list(
        query: str | None = Query(default=None, max_length=200),
        case_status: Literal["active", "archived"] | None = None,
        analysis_status: Literal[
            "not_started", "in_progress", "needs_review", "completed"
        ]
        | None = None,
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=100),
    ) -> CaseListResponse:
        items, total = list_cases(
            current_settings.database_path,
            CaseQuery(
                query=query,
                case_status=case_status,
                analysis_status=analysis_status,
                page=page,
                page_size=page_size,
            ),
        )
        current_sandbox = sandbox_workspace(current_settings.database_path)
        return CaseListResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            counts=case_dashboard_counts(current_settings.database_path),
            sandbox_state=current_sandbox["state"],
            sandbox_installation_enabled=current_sandbox[
                "installation_enabled"
            ],
        )

    @application.get(
        "/api/v1/cases/{case_id}",
        response_model=CaseDetailResponse,
    )
    def case_detail(case_id: str) -> CaseDetailResponse:
        try:
            return CaseDetailResponse(
                **get_case(current_settings.database_path, case_id)
            )
        except CaseNotFoundError as error:
            raise HTTPException(
                status_code=404, detail="The requested case was not found."
            ) from error

    @application.post(
        "/api/v1/cases/{case_id}/archive",
        response_model=CaseDetailResponse,
    )
    def archive_case(case_id: str) -> CaseDetailResponse:
        try:
            case = set_case_archived(
                current_settings.database_path, case_id, archived=True
            )
        except CaseNotFoundError as error:
            raise HTTPException(
                status_code=404, detail="The requested case was not found."
            ) from error
        record_event(current_settings.database_path, "case_archived", case_id)
        return CaseDetailResponse(**case)

    @application.post(
        "/api/v1/cases/{case_id}/restore",
        response_model=CaseDetailResponse,
    )
    def restore_case(case_id: str) -> CaseDetailResponse:
        try:
            case = set_case_archived(
                current_settings.database_path, case_id, archived=False
            )
        except CaseNotFoundError as error:
            raise HTTPException(
                status_code=404, detail="The requested case was not found."
            ) from error
        record_event(current_settings.database_path, "case_restored", case_id)
        return CaseDetailResponse(**case)

    @application.post(
        "/api/v1/cases/{case_id}/opened",
        response_model=AuditEventResponse,
        status_code=201,
    )
    def case_opened(case_id: str) -> AuditEventResponse:
        try:
            get_case(current_settings.database_path, case_id)
        except CaseNotFoundError as error:
            raise HTTPException(
                status_code=404, detail="The requested case was not found."
            ) from error
        record_event(current_settings.database_path, "case_opened", case_id)
        return AuditEventResponse()

    @application.get(
        "/api/v1/findings/samples",
        response_model=FindingSampleListResponse,
    )
    def finding_samples() -> FindingSampleListResponse:
        return FindingSampleListResponse(
            samples=list_finding_samples(current_settings.database_path)
        )

    @application.post(
        "/api/v1/findings/samples/{sample_id}/recalculate",
        response_model=RiskSnapshotResponse,
    )
    def recalculate_findings(sample_id: str) -> RiskSnapshotResponse:
        try:
            return RiskSnapshotResponse(
                **recalculate_sample(
                    current_settings.database_path,
                    sample_id,
                )
            )
        except FindingRecalculationError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.post(
        "/api/v1/findings/{finding_id}/review",
        response_model=FindingReviewResponse,
    )
    def update_finding_review(
        finding_id: str,
        payload: FindingReviewRequest,
    ) -> FindingReviewResponse:
        try:
            return FindingReviewResponse(
                **review_finding(
                    current_settings.database_path,
                    finding_id,
                    payload.disposition,
                    payload.note,
                )
            )
        except FindingNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The current finding was not found.",
            ) from error
        except FindingReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get(
        "/api/v1/indicators",
        response_model=IndicatorWorkspaceResponse,
    )
    def indicator_workspace() -> IndicatorWorkspaceResponse:
        return IndicatorWorkspaceResponse(
            **list_indicators(current_settings.database_path)
        )

    @application.post(
        "/api/v1/indicators/{indicator_id}/review",
        response_model=IndicatorReviewResponse,
    )
    def update_indicator_review(
        indicator_id: str,
        payload: IndicatorReviewRequest,
    ) -> IndicatorReviewResponse:
        try:
            return IndicatorReviewResponse(
                **review_indicator(
                    current_settings.database_path,
                    indicator_id,
                    payload.case_id,
                    payload.disposition,
                    payload.note,
                )
            )
        except IndicatorNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The indicator was not found in the selected case.",
            ) from error
        except IndicatorReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get(
        "/api/v1/reports/cases",
        response_model=ReportWorkspaceResponse,
    )
    def report_cases() -> ReportWorkspaceResponse:
        return ReportWorkspaceResponse(
            **list_report_cases(current_settings)
        )

    @application.post(
        "/api/v1/reports/cases/{case_id}",
        response_model=ReportVersionResponse,
    )
    def create_report(
        case_id: str,
        payload: ReportGenerateRequest,
    ) -> ReportVersionResponse:
        try:
            return ReportVersionResponse(
                **generate_report(
                    current_settings,
                    case_id,
                    payload.sample_ids,
                )
            )
        except ReportNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The selected case was not found.",
            ) from error
        except ReportGenerationError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get("/api/v1/reports/files/{file_id}")
    def download_report_file(file_id: str) -> FileResponse:
        try:
            path, mime_type, filename = report_file(
                current_settings,
                file_id,
            )
        except ReportNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The issued report file was not found.",
            ) from error
        except ReportIntegrityError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return FileResponse(
            path,
            media_type=mime_type,
            filename=filename,
        )

    def intake_response(job: IntakeJob) -> IntakeJobResponse:
        result = (
            IntakeResultResponse(
                case_id=job.result.case_id,
                sample_id=job.result.sample_id,
                case_number=job.result.case_number,
                sha256=job.result.sha256,
            )
            if job.result
            else None
        )
        return IntakeJobResponse(
            id=job.id,
            status=job.status,
            progress=job.progress,
            message=job.message,
            error_code=job.error_code,
            existing_case_id=job.existing_case_id,
            result=result,
        )

    @application.post(
        "/api/v1/intakes",
        response_model=IntakeJobResponse,
        status_code=202,
    )
    def create_intake(payload: IntakeCreateRequest) -> IntakeJobResponse:
        request = IntakeRequest(
            case_number=payload.case_number,
            title=payload.title,
            officer_name=payload.officer_name,
            agency_unit=payload.agency_unit,
            source_description=payload.source_description,
            case_notes=payload.case_notes,
            legal_authorization=payload.legal_authorization,
            collection_timezone=payload.collection_timezone,
            apk_path=payload.apk_path,
            attachments=tuple(
                IntakeAttachment(
                    path=attachment.path,
                    source_description=attachment.source_description,
                )
                for attachment in payload.attachments
            ),
        )
        return intake_response(application.state.intake_manager.create(request))

    @application.get(
        "/api/v1/intakes/{job_id}",
        response_model=IntakeJobResponse,
    )
    def intake_status(job_id: str) -> IntakeJobResponse:
        try:
            job = application.state.intake_manager.get(job_id)
        except KeyError as error:
            raise HTTPException(
                status_code=404, detail="The requested intake was not found."
            ) from error
        return intake_response(job)

    @application.delete(
        "/api/v1/intakes/{job_id}",
        response_model=IntakeJobResponse,
    )
    def cancel_intake(job_id: str) -> IntakeJobResponse:
        try:
            job = application.state.intake_manager.cancel(job_id)
        except KeyError as error:
            raise HTTPException(
                status_code=404, detail="The requested intake was not found."
            ) from error
        return intake_response(job)

    @application.get(
        "/api/v1/static-analysis/samples",
        response_model=StaticSampleListResponse,
    )
    def static_samples() -> StaticSampleListResponse:
        return StaticSampleListResponse(
            samples=list_static_samples(current_settings.database_path)
        )

    @application.post(
        "/api/v1/static-analysis/samples/{sample_id}/jobs",
        response_model=StaticJobResponse,
        status_code=202,
    )
    def create_static_job(sample_id: str) -> StaticJobResponse:
        try:
            return StaticJobResponse(
                **application.state.static_manager.create(sample_id)
            )
        except StaticSampleNotFoundError as error:
            raise HTTPException(
                status_code=404, detail="The requested APK sample was not found."
            ) from error
        except StaticAnalysisError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.get(
        "/api/v1/static-analysis/jobs/{job_id}",
        response_model=StaticJobResponse,
    )
    def static_job_status(job_id: str) -> StaticJobResponse:
        try:
            return StaticJobResponse(
                **get_static_job(current_settings.database_path, job_id)
            )
        except StaticJobNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested static-analysis job was not found.",
            ) from error

    @application.delete(
        "/api/v1/static-analysis/jobs/{job_id}",
        response_model=StaticJobResponse,
    )
    def cancel_static_job(job_id: str) -> StaticJobResponse:
        try:
            return StaticJobResponse(
                **application.state.static_manager.cancel(job_id)
            )
        except StaticJobNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested static-analysis job was not found.",
            ) from error

    @application.post(
        "/api/v1/static-analysis/jobs/{job_id}/retry",
        response_model=StaticJobResponse,
        status_code=202,
    )
    def retry_static_job(job_id: str) -> StaticJobResponse:
        try:
            return StaticJobResponse(
                **application.state.static_manager.retry(job_id)
            )
        except StaticJobNotFoundError as error:
            raise HTTPException(
                status_code=404,
                detail="The requested static-analysis job was not found.",
            ) from error
        except StaticAnalysisError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @application.post(
        "/api/v1/audit/events",
        response_model=AuditEventResponse,
        status_code=201,
    )
    def create_audit_event(event: AuditEventRequest) -> AuditEventResponse:
        record_event(current_settings.database_path, event.action, event.detail)
        return AuditEventResponse()

    return application


app = create_app()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the local analysis service.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_args()
    uvicorn.run(app, host=arguments.host, port=arguments.port, log_level="info")
