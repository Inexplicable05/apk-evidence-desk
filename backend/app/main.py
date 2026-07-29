from __future__ import annotations

import argparse
import sqlite3
import uuid
from contextlib import asynccontextmanager
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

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
from .features import FEATURES
from .schemas import (
    AuditEventRequest,
    AuditEventResponse,
    CaseDetailResponse,
    CaseListResponse,
    FeatureListResponse,
    HealthResponse,
    ReadinessItem,
    ReadinessResponse,
)


def create_app(settings: Settings | None = None) -> FastAPI:
    current_settings = settings or Settings.from_environment()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        current_settings.ensure_directories()
        schema_version = run_migrations(current_settings.database_path)
        application.state.settings = current_settings
        application.state.schema_version = schema_version
        record_event(
            current_settings.database_path,
            "service_started",
            f"schema_version={schema_version}",
        )
        yield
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
        allow_methods=["GET", "POST"],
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
                    "details": exception.errors(),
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
                status="not_checked",
                detail="Tool checks are scheduled for later analysis phases.",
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
        return CaseListResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            counts=case_dashboard_counts(current_settings.database_path),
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
