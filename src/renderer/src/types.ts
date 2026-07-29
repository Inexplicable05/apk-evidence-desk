export type BackendStatus = "starting" | "ready" | "error" | "stopped";
export type ReadinessStatus = "ready" | "warning" | "blocked" | "not_checked";

export interface BackendState {
  status: BackendStatus;
  apiBaseUrl: string | null;
  message: string;
}

export interface HealthResponse {
  status: "ok";
  service: string;
  version: string;
  database: "ready";
  data_directory: string;
}

export interface ReadinessItem {
  id: string;
  label: string;
  status: ReadinessStatus;
  detail: string;
}

export interface ReadinessResponse {
  overall: ReadinessStatus;
  checks: ReadinessItem[];
}

export interface Feature {
  id: string;
  label: string;
  route: string;
  phase: number;
  phaseName: string;
  available: boolean;
}

export type CaseStatus = "active" | "archived";
export type AnalysisStepStatus =
  | "not_started"
  | "queued"
  | "running"
  | "partial"
  | "completed"
  | "failed";
export type OverallAnalysisStatus =
  | "not_started"
  | "in_progress"
  | "needs_review"
  | "completed";
export type ReportStatus =
  | "not_available"
  | "available"
  | "outdated"
  | "failed";
export type EvidenceStatus = "not_created" | "available" | "missing";

export interface CaseSummary {
  id: string;
  case_number: string;
  title: string;
  officer_name: string;
  agency_unit: string | null;
  case_status: CaseStatus;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  sample_count: number;
  primary_apk_filename: string | null;
  primary_sha256: string | null;
  static_status: AnalysisStepStatus;
  dynamic_status: AnalysisStepStatus;
  report_status: ReportStatus;
  overall_analysis_status: OverallAnalysisStatus;
  evidence_status: EvidenceStatus;
}

export interface CaseSample {
  id: string;
  apk_filename: string;
  sha256: string;
  static_status: AnalysisStepStatus;
  dynamic_status: AnalysisStepStatus;
  report_status: ReportStatus;
  created_at: string;
}

export interface CaseDetail extends CaseSummary {
  samples: CaseSample[];
}

export interface CaseDashboardCounts {
  active: number;
  in_progress: number;
  needs_review: number;
  archived: number;
}

export interface CaseListResponse {
  items: CaseSummary[];
  total: number;
  page: number;
  page_size: number;
  counts: CaseDashboardCounts;
}

export interface SelectedFile {
  path: string;
  name: string;
  size: number;
}

export interface IntakeAttachmentInput {
  path: string;
  source_description: string;
}

export interface IntakeCreateInput {
  case_number: string;
  title: string;
  officer_name: string;
  agency_unit: string | null;
  source_description: string;
  case_notes: string | null;
  legal_authorization: string | null;
  collection_timezone: string;
  apk_path: string;
  attachments: IntakeAttachmentInput[];
}

export type IntakeJobStatus =
  | "queued"
  | "validating"
  | "copying"
  | "validating_apk"
  | "verifying"
  | "committing"
  | "completed"
  | "failed"
  | "cancelled"
  | "duplicate";

export interface IntakeResult {
  case_id: string;
  sample_id: string;
  case_number: string;
  sha256: string;
}

export interface IntakeJob {
  id: string;
  status: IntakeJobStatus;
  progress: number;
  message: string;
  error_code: string | null;
  existing_case_id: string | null;
  result: IntakeResult | null;
}

export interface ElectronBridge {
  getBackendState: () => Promise<BackendState>;
  restartBackend: () => Promise<BackendState>;
  getPlatform: () => Promise<string>;
  selectApk: () => Promise<SelectedFile | null>;
  selectSupportingEvidence: () => Promise<SelectedFile[]>;
  onBackendStateChange: (
    callback: (state: BackendState) => void
  ) => () => void;
}

declare global {
  interface Window {
    apkAnalysis: ElectronBridge;
  }
}
