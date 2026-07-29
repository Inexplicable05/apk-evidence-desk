import type {
  CaseDetail,
  CaseListResponse,
  CaseStatus,
  DynamicRun,
  DynamicWorkspace,
  GuidedActionInput,
  GuidedSession,
  GuidedWorkspace,
  GraphFilters,
  GraphRelationshipReview,
  GraphReviewDisposition,
  GraphWorkspace,
  FindingDisposition,
  FindingReview,
  FindingSampleListResponse,
  HealthResponse,
  IndicatorDisposition,
  IndicatorReview,
  IndicatorWorkspace,
  IntakeCreateInput,
  IntakeJob,
  OverallAnalysisStatus,
  ReadinessResponse,
  ReportVersion,
  ReportWorkspace,
  RiskSnapshot,
  SandboxResetJob,
  SandboxWorkspace,
  StaticJob,
  StaticSampleListResponse
} from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status?: number
  ) {
    super(message);
  }
}

async function readErrorMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as {
      error?: { message?: string };
      detail?: string;
    };
    return (
      body.error?.message ??
      body.detail ??
      `Local service returned ${response.status}.`
    );
  } catch {
    return `Local service returned ${response.status}.`;
  }
}

async function requestJson<T>(
  apiBaseUrl: string,
  path: string,
  init?: RequestInit
): Promise<T> {
  const response = await fetch(`${apiBaseUrl}${path}`, {
    ...init,
    headers: {
      Accept: "application/json",
      ...init?.headers
    }
  });

  if (!response.ok) {
    throw new ApiError(await readErrorMessage(response), response.status);
  }

  return response.json() as Promise<T>;
}

export async function loadSystemData(apiBaseUrl: string): Promise<{
  health: HealthResponse;
  readiness: ReadinessResponse;
}> {
  const [health, readiness] = await Promise.all([
    requestJson<HealthResponse>(apiBaseUrl, "/api/v1/health"),
    requestJson<ReadinessResponse>(apiBaseUrl, "/api/v1/readiness")
  ]);

  return { health, readiness };
}

export interface CaseListParameters {
  query?: string;
  caseStatus?: CaseStatus | "all";
  analysisStatus?: OverallAnalysisStatus | "all";
  page?: number;
  pageSize?: number;
  signal?: AbortSignal;
}

export function loadCases(
  apiBaseUrl: string,
  parameters: CaseListParameters
): Promise<CaseListResponse> {
  const search = new URLSearchParams();
  const trimmedQuery = parameters.query?.trim();
  if (trimmedQuery) {
    search.set("query", trimmedQuery);
  }
  if (parameters.caseStatus && parameters.caseStatus !== "all") {
    search.set("case_status", parameters.caseStatus);
  }
  if (
    parameters.analysisStatus &&
    parameters.analysisStatus !== "all"
  ) {
    search.set("analysis_status", parameters.analysisStatus);
  }
  search.set("page", String(parameters.page ?? 1));
  search.set("page_size", String(parameters.pageSize ?? 50));

  return requestJson<CaseListResponse>(
    apiBaseUrl,
    `/api/v1/cases?${search.toString()}`,
    { signal: parameters.signal }
  );
}

export function loadCase(
  apiBaseUrl: string,
  caseId: string,
  signal?: AbortSignal
): Promise<CaseDetail> {
  return requestJson<CaseDetail>(
    apiBaseUrl,
    `/api/v1/cases/${encodeURIComponent(caseId)}`,
    { signal }
  );
}

export function setCaseArchived(
  apiBaseUrl: string,
  caseId: string,
  archived: boolean
): Promise<CaseDetail> {
  return requestJson<CaseDetail>(
    apiBaseUrl,
    `/api/v1/cases/${encodeURIComponent(caseId)}/${
      archived ? "archive" : "restore"
    }`,
    { method: "POST" }
  );
}

export async function recordCaseOpened(
  apiBaseUrl: string,
  caseId: string
): Promise<void> {
  await requestJson(
    apiBaseUrl,
    `/api/v1/cases/${encodeURIComponent(caseId)}/opened`,
    { method: "POST" }
  );
}

export async function recordAuditEvent(
  apiBaseUrl: string,
  action: string,
  detail: string
): Promise<void> {
  const response = await fetch(`${apiBaseUrl}/api/v1/audit/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, detail })
  });

  if (!response.ok) {
    throw new ApiError("The audit event could not be recorded.", response.status);
  }
}

export function startIntake(
  apiBaseUrl: string,
  input: IntakeCreateInput
): Promise<IntakeJob> {
  return requestJson<IntakeJob>(apiBaseUrl, "/api/v1/intakes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  });
}

export function getIntake(
  apiBaseUrl: string,
  jobId: string
): Promise<IntakeJob> {
  return requestJson<IntakeJob>(
    apiBaseUrl,
    `/api/v1/intakes/${encodeURIComponent(jobId)}`
  );
}

export function cancelIntake(
  apiBaseUrl: string,
  jobId: string
): Promise<IntakeJob> {
  return requestJson<IntakeJob>(
    apiBaseUrl,
    `/api/v1/intakes/${encodeURIComponent(jobId)}`,
    { method: "DELETE" }
  );
}

export function loadStaticSamples(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<StaticSampleListResponse> {
  return requestJson<StaticSampleListResponse>(
    apiBaseUrl,
    "/api/v1/static-analysis/samples",
    { signal }
  );
}

export function startStaticAnalysis(
  apiBaseUrl: string,
  sampleId: string
): Promise<StaticJob> {
  return requestJson<StaticJob>(
    apiBaseUrl,
    `/api/v1/static-analysis/samples/${encodeURIComponent(sampleId)}/jobs`,
    { method: "POST" }
  );
}

export function getStaticJob(
  apiBaseUrl: string,
  jobId: string
): Promise<StaticJob> {
  return requestJson<StaticJob>(
    apiBaseUrl,
    `/api/v1/static-analysis/jobs/${encodeURIComponent(jobId)}`
  );
}

export function cancelStaticAnalysis(
  apiBaseUrl: string,
  jobId: string
): Promise<StaticJob> {
  return requestJson<StaticJob>(
    apiBaseUrl,
    `/api/v1/static-analysis/jobs/${encodeURIComponent(jobId)}`,
    { method: "DELETE" }
  );
}

export function retryStaticAnalysis(
  apiBaseUrl: string,
  jobId: string
): Promise<StaticJob> {
  return requestJson<StaticJob>(
    apiBaseUrl,
    `/api/v1/static-analysis/jobs/${encodeURIComponent(jobId)}/retry`,
    { method: "POST" }
  );
}

export function loadFindingSamples(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<FindingSampleListResponse> {
  return requestJson<FindingSampleListResponse>(
    apiBaseUrl,
    "/api/v1/findings/samples",
    { signal }
  );
}

export function recalculateFindings(
  apiBaseUrl: string,
  sampleId: string
): Promise<RiskSnapshot> {
  return requestJson<RiskSnapshot>(
    apiBaseUrl,
    `/api/v1/findings/samples/${encodeURIComponent(sampleId)}/recalculate`,
    { method: "POST" }
  );
}

export function saveFindingReview(
  apiBaseUrl: string,
  findingId: string,
  disposition: FindingDisposition,
  note: string | null
): Promise<FindingReview> {
  return requestJson<FindingReview>(
    apiBaseUrl,
    `/api/v1/findings/${encodeURIComponent(findingId)}/review`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ disposition, note })
    }
  );
}

export function loadIndicatorWorkspace(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<IndicatorWorkspace> {
  return requestJson<IndicatorWorkspace>(
    apiBaseUrl,
    "/api/v1/indicators",
    { signal }
  );
}

export function saveIndicatorReview(
  apiBaseUrl: string,
  indicatorId: string,
  caseId: string,
  disposition: IndicatorDisposition,
  note: string | null
): Promise<IndicatorReview> {
  return requestJson<IndicatorReview>(
    apiBaseUrl,
    `/api/v1/indicators/${encodeURIComponent(indicatorId)}/review`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_id: caseId,
        disposition,
        note
      })
    }
  );
}

export function loadReportWorkspace(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<ReportWorkspace> {
  return requestJson<ReportWorkspace>(
    apiBaseUrl,
    "/api/v1/reports/cases",
    { signal }
  );
}

export function generateCaseReport(
  apiBaseUrl: string,
  caseId: string,
  sampleIds: string[]
): Promise<ReportVersion> {
  return requestJson<ReportVersion>(
    apiBaseUrl,
    `/api/v1/reports/cases/${encodeURIComponent(caseId)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_ids: sampleIds })
    }
  );
}

export function loadSandboxWorkspace(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<SandboxWorkspace> {
  return requestJson<SandboxWorkspace>(apiBaseUrl, "/api/v1/sandbox", {
    signal
  });
}

export function runSandboxChecks(
  apiBaseUrl: string
): Promise<SandboxWorkspace> {
  return requestJson<SandboxWorkspace>(
    apiBaseUrl,
    "/api/v1/sandbox/checks",
    { method: "POST" }
  );
}

export function selectSandboxProfile(
  apiBaseUrl: string,
  avdName: string
): Promise<SandboxWorkspace> {
  return requestJson<SandboxWorkspace>(
    apiBaseUrl,
    "/api/v1/sandbox/profiles/select",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ avd_name: avdName })
    }
  );
}

export function verifySandboxReset(
  apiBaseUrl: string
): Promise<SandboxResetJob> {
  return requestJson<SandboxResetJob>(
    apiBaseUrl,
    "/api/v1/sandbox/reset",
    { method: "POST" }
  );
}

export function getSandboxResetJob(
  apiBaseUrl: string,
  jobId: string
): Promise<SandboxResetJob> {
  return requestJson<SandboxResetJob>(
    apiBaseUrl,
    `/api/v1/sandbox/reset/${encodeURIComponent(jobId)}`
  );
}

export function cancelSandboxReset(
  apiBaseUrl: string,
  jobId: string
): Promise<SandboxResetJob> {
  return requestJson<SandboxResetJob>(
    apiBaseUrl,
    `/api/v1/sandbox/reset/${encodeURIComponent(jobId)}`,
    { method: "DELETE" }
  );
}

export function loadDynamicWorkspace(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<DynamicWorkspace> {
  return requestJson<DynamicWorkspace>(
    apiBaseUrl,
    "/api/v1/dynamic-runs",
    { signal }
  );
}

export function startDynamicRun(
  apiBaseUrl: string,
  sampleId: string
): Promise<DynamicRun> {
  return requestJson<DynamicRun>(
    apiBaseUrl,
    `/api/v1/dynamic-runs/samples/${encodeURIComponent(sampleId)}`,
    { method: "POST" }
  );
}

export function getDynamicRun(
  apiBaseUrl: string,
  runId: string
): Promise<DynamicRun> {
  return requestJson<DynamicRun>(
    apiBaseUrl,
    `/api/v1/dynamic-runs/${encodeURIComponent(runId)}`
  );
}

export function cancelDynamicRun(
  apiBaseUrl: string,
  runId: string
): Promise<DynamicRun> {
  return requestJson<DynamicRun>(
    apiBaseUrl,
    `/api/v1/dynamic-runs/${encodeURIComponent(runId)}`,
    { method: "DELETE" }
  );
}

export function loadGuidedWorkspace(
  apiBaseUrl: string,
  signal?: AbortSignal
): Promise<GuidedWorkspace> {
  return requestJson<GuidedWorkspace>(
    apiBaseUrl,
    "/api/v1/guided-sessions",
    { signal }
  );
}

export function startGuidedSession(
  apiBaseUrl: string,
  sampleId: string,
  consented: boolean
): Promise<GuidedSession> {
  return requestJson<GuidedSession>(
    apiBaseUrl,
    `/api/v1/guided-sessions/samples/${encodeURIComponent(sampleId)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ consented })
    }
  );
}

export function sendGuidedAction(
  apiBaseUrl: string,
  sessionId: string,
  input: GuidedActionInput
): Promise<GuidedSession> {
  return requestJson<GuidedSession>(
    apiBaseUrl,
    `/api/v1/guided-sessions/${encodeURIComponent(sessionId)}/actions`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input)
    }
  );
}

export function loadEvidenceGraph(
  apiBaseUrl: string,
  filters: GraphFilters,
  signal?: AbortSignal
): Promise<GraphWorkspace> {
  const query = new URLSearchParams();
  if (filters.caseId) query.set("case_id", filters.caseId);
  if (filters.source !== "all") query.set("source", filters.source);
  if (filters.confidence !== "all") {
    query.set("confidence", filters.confidence);
  }
  if (filters.observedFrom) {
    query.set("observed_from", new Date(filters.observedFrom).toISOString());
  }
  if (filters.observedTo) {
    const end = new Date(filters.observedTo);
    end.setHours(23, 59, 59, 999);
    query.set("observed_to", end.toISOString());
  }
  query.set("include_archived", String(filters.includeArchived));
  query.set("include_suppressed", String(filters.includeSuppressed));
  return requestJson<GraphWorkspace>(
    apiBaseUrl,
    `/api/v1/evidence-graph?${query.toString()}`,
    { signal }
  );
}

export function saveGraphRelationshipReview(
  apiBaseUrl: string,
  relationshipId: string,
  caseId: string,
  disposition: GraphReviewDisposition,
  note: string | null
): Promise<GraphRelationshipReview> {
  return requestJson<GraphRelationshipReview>(
    apiBaseUrl,
    `/api/v1/evidence-graph/relationships/${encodeURIComponent(relationshipId)}/review`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_id: caseId,
        disposition,
        note
      })
    }
  );
}
