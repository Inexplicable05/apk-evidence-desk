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
  sandbox_state: "not_checked" | "ready" | "blocked" | "failed";
  sandbox_installation_enabled: boolean;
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

export interface StaticIdentity {
  app_name: string | null;
  package_name: string;
  version_name: string | null;
  version_code: string | null;
  minimum_sdk: string | null;
  target_sdk: string | null;
  main_activity: string | null;
  architectures: string[];
  dex_files: string[];
  native_libraries: string[];
  claim_label: "Found in APK";
}

export interface StaticCertificate {
  sha256: string;
  sha1: string;
  subject: string;
  issuer: string;
  serial_number: string;
  signature_algorithm: string;
  hash_algorithm: string;
  valid_from: string;
  valid_until: string;
  debug_certificate: boolean;
  claim_label: "Found in APK";
}

export interface StaticPermission {
  name: string;
  short_name: string;
  group: string;
  risk: "high" | "medium" | "standard";
  explanation: string;
  claim_label: "Requested by APK";
}

export interface StaticIntentFilter {
  actions: string[];
  categories: string[];
  data: Record<string, string>[];
}

export interface StaticComponent {
  kind: string;
  name: string;
  exported: boolean | null;
  exported_basis: string;
  permission: string | null;
  intent_filters: StaticIntentFilter[];
  deep_links: Record<string, string>[];
  claim_label: "Found in APK";
}

export interface StaticBehavior {
  id: string;
  label: string;
  evidence: string[];
  claim_label: "Found in APK" | "Requested by APK";
}

export interface AdvancedFileCategory {
  name: string;
  count: number;
}

export interface AdvancedNotableFile {
  path: string;
  category: string;
  size: number;
  compressed_size: number;
  flags: string[];
}

export interface AdvancedDexSummary {
  path: string;
  strings: number;
  method_references: number;
  classes: number;
}

export interface AdvancedCodeFinding {
  id: string;
  title: string;
  severity: "high" | "medium" | "info";
  confidence: "high" | "medium" | "low";
  summary: string;
  evidence: { value: string; source: string }[];
  sources: string[];
  claim_label: "Suspected capability";
  review_status: "Needs Expert Review";
}

export interface AdvancedIndicator {
  type: string;
  value: string;
  sensitive: boolean;
  fingerprint: string | null;
  sources: string[];
  occurrences: number;
  secret_kind?: string;
  claim_label: "Found in APK";
  review_status: "Needs Expert Review";
}

export interface AdvancedSdk {
  id: string;
  name: string;
  category: string;
  package_prefix: string;
  class_count: number;
  ownership: "Third-party code";
  confidence: "high" | "medium" | "low";
  claim_label: "Found in code";
  review_status: "Needs Expert Review";
}

export interface AdvancedProtection {
  id: string;
  title: string;
  detail: string;
  confidence: "high" | "medium" | "low";
  claim_label: "Suspected protection" | "Found in APK";
  review_status: "Needs Expert Review";
}

export interface AdvancedIntegrityCheck {
  id: string;
  title: string;
  status: "found" | "not_found" | "not_determined";
  detail: string;
  claim_label: "Found in APK" | "Analysis limitation";
}

export interface AdvancedAdapter {
  id: string;
  name: string;
  status: "completed" | "partial" | "optional" | "unavailable";
  adapter_version: string | null;
  engine_version: string | null;
  optional: boolean;
  detail: string;
}

export interface AdvancedStaticResult {
  inventory: {
    entry_count: number;
    inspected_entry_count: number;
    total_uncompressed_size: number;
    categories: AdvancedFileCategory[];
    notable_files: AdvancedNotableFile[];
    dex_summaries: AdvancedDexSummary[];
    limits: Record<string, number>;
    anomaly_counts: Record<string, number>;
    uniform_timestamp: boolean;
  };
  code_index: {
    indexed_strings: number;
    method_references: number;
    class_names: number;
    app_owned_classes: number;
    other_classes: number;
    source_artifact: string;
  };
  findings: AdvancedCodeFinding[];
  indicators: AdvancedIndicator[];
  sdks: AdvancedSdk[];
  protections: AdvancedProtection[];
  integrity_checks: AdvancedIntegrityCheck[];
  adapters: AdvancedAdapter[];
  rule_set: {
    name: string;
    version: string;
  };
  partial_reasons: string[];
  claim_label: "Static code evidence";
  limitations: string[];
}

export interface StaticResult {
  tool: { name: string; version: string };
  identity: StaticIdentity;
  signature: {
    signed: boolean;
    detected_schemes: Record<string, boolean | null>;
    integrity_verification: {
      status: "verified" | "failed" | "not_available";
      tool: string;
      detail: string;
      schemes: Record<string, boolean>;
    };
    certificates: StaticCertificate[];
    claim_label: "Found in APK";
  };
  permissions: StaticPermission[];
  components: StaticComponent[];
  behaviors: StaticBehavior[];
  configuration: {
    debuggable: boolean | null;
    allow_backup: boolean | null;
    uses_cleartext_traffic: boolean | null;
    network_security_config: string | null;
  };
  advanced: AdvancedStaticResult;
  partial_reasons: string[];
}

export type StaticJobStatus =
  | "queued"
  | "running"
  | "partial"
  | "completed"
  | "failed"
  | "cancelled";

export interface StaticJob {
  id: string;
  sample_id: string;
  status: StaticJobStatus;
  progress: number;
  message: string;
  error_code: string | null;
  partial_reason: string | null;
  tool_name: string;
  tool_version: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  result: StaticResult | null;
}

export interface StaticSample {
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  apk_filename: string;
  sha256: string;
  file_size: number | null;
  static_status: AnalysisStepStatus;
  latest_job: StaticJob | null;
}

export interface StaticSampleListResponse {
  samples: StaticSample[];
}

export type RiskLevel =
  | "low"
  | "medium"
  | "high"
  | "critical"
  | "needs_expert_review";
export type FindingSeverity = "low" | "medium" | "high" | "critical";
export type FindingConfidence = "low" | "medium" | "high";
export type FindingDisposition =
  | "unreviewed"
  | "relevant"
  | "not_relevant"
  | "needs_expert"
  | "referred";

export interface FindingSource {
  evidence_id: string;
  display_name: string;
  value_summary: string;
  claim_label: string;
  tool_name: string;
  tool_version: string;
  artifact_id: string;
  artifact_type: string;
  artifact_sha256: string;
}

export interface FindingReview {
  disposition: FindingDisposition;
  note: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  updated_at: string | null;
}

export interface RiskFinding {
  id: string;
  rule_id: string;
  category: string;
  title: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  analysis_type: "static" | "dynamic";
  claim_status: "possible" | "observed";
  why_it_matters: string;
  recommended_next_step: string;
  evidence_ids: string[];
  sources: FindingSource[];
  evidence_conflict: boolean;
  conflict_note: string | null;
  score_contribution: number;
  review: FindingReview;
}

export interface RiskSnapshot {
  id: string;
  static_job_id: string;
  rule_set_version: string;
  evidence_fingerprint: string;
  overall_risk: RiskLevel;
  risk_points: number;
  coverage_status: "complete" | "partial";
  coverage_note: string | null;
  explanation: string[];
  generated_at: string;
  findings: RiskFinding[];
}

export interface FindingSample {
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  case_status: CaseStatus;
  apk_filename: string;
  sha256: string;
  file_size: number | null;
  static_status: AnalysisStepStatus;
  latest_job_status: StaticJobStatus | null;
  snapshot_stale: boolean;
  snapshot: RiskSnapshot | null;
}

export interface FindingSampleListResponse {
  samples: FindingSample[];
}

export type IndicatorType =
  | "hash"
  | "domain"
  | "ip_address"
  | "url"
  | "certificate"
  | "email"
  | "phone"
  | "account"
  | "payment_id"
  | "cryptocurrency_wallet"
  | "network_port"
  | "secret";
export type LeadCategory =
  | "infrastructure"
  | "developer"
  | "communication"
  | "financial"
  | "campaign";
export type IndicatorValidationStatus =
  | "valid"
  | "malformed"
  | "private"
  | "placeholder"
  | "third_party_sdk";
export type IndicatorDisposition =
  | "unreviewed"
  | "relevant"
  | "not_relevant"
  | "false_positive"
  | "needs_expert"
  | "referred";

export interface IndicatorRelatedFinding {
  id: string;
  sample_id: string;
  title: string;
  severity: FindingSeverity;
}

export interface IndicatorObservation {
  id: string;
  evidence_id: string;
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  case_status: CaseStatus;
  apk_filename: string;
  job_id: string;
  source_artifact_id: string;
  artifact_type: string;
  artifact_sha256: string;
  claim_label: string;
  tool_name: string;
  tool_version: string;
  source_paths: string[];
  occurrence_count: number;
  observed_at: string;
  related_findings: IndicatorRelatedFinding[];
}

export interface IndicatorReview {
  case_id: string;
  case_number: string;
  disposition: IndicatorDisposition;
  note: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  updated_at: string | null;
}

export interface IndicatorRecord {
  id: string;
  indicator_type: IndicatorType;
  display_value: string;
  sensitive: boolean;
  value_fingerprint: string | null;
  lead_category: LeadCategory;
  validation_status: IndicatorValidationStatus;
  confidence: FindingConfidence;
  first_observed_at: string;
  last_observed_at: string;
  sample_count: number;
  case_count: number;
  external_identity_status:
    | "requires_legal_process"
    | "not_applicable";
  attribution_statement: string;
  observations: IndicatorObservation[];
  reviews: IndicatorReview[];
}

export interface IndicatorSample {
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  case_status: CaseStatus;
  apk_filename: string;
  indicator_count: number;
}

export interface IndicatorWorkspace {
  indicators: IndicatorRecord[];
  samples: IndicatorSample[];
  summary: {
    indicator_count: number;
    needs_review_count: number;
    correlated_count: number;
    flagged_count: number;
  };
}

export type ReportAvailability =
  | "available"
  | "outdated"
  | "superseded"
  | "failed"
  | "generating";
export type ReportFileType =
  | "officer_pdf"
  | "technical_html"
  | "indicators_json"
  | "indicators_csv"
  | "snapshot_json"
  | "manifest_json"
  | "evidence_package_zip";

export interface ReportFile {
  id: string;
  file_type: ReportFileType;
  filename: string;
  local_path: string;
  mime_type: string;
  sha256: string;
  file_size: number;
}

export interface ReportVersion {
  id: string;
  case_id: string;
  version: number;
  status: "generating" | "completed" | "failed";
  availability: ReportAvailability;
  snapshot_schema_version: string;
  source_fingerprint: string | null;
  snapshot_sha256: string | null;
  package_sha256: string | null;
  generated_by: string;
  error_message: string | null;
  generated_at: string;
  completed_at: string | null;
  sample_ids: string[];
  files: ReportFile[];
}

export interface ReportSample {
  sample_id: string;
  apk_filename: string;
  sha256: string;
  static_status: AnalysisStepStatus;
  dynamic_status: AnalysisStepStatus;
  report_status: ReportStatus;
}

export interface ReportCase {
  case_id: string;
  case_number: string;
  case_title: string;
  case_status: CaseStatus;
  officer_name: string;
  evidence_available: boolean;
  samples: ReportSample[];
  reports: ReportVersion[];
}

export interface ReportWorkspace {
  cases: ReportCase[];
  summary: {
    case_count: number;
    report_version_count: number;
    outdated_count: number;
    ready_case_count: number;
  };
}

export type SandboxCheckStatus =
  | "passed"
  | "warning"
  | "blocked"
  | "not_checked";
export type SandboxState =
  | "not_checked"
  | "checking"
  | "ready"
  | "blocked"
  | "failed"
  | "repairing";
export type SandboxCheckCategory =
  | "host"
  | "tools"
  | "profile"
  | "isolation"
  | "reset";

export interface SandboxCheck {
  key: string;
  category: SandboxCheckCategory;
  label: string;
  status: SandboxCheckStatus;
  detail: string;
  repair_guidance: string | null;
  detected_value: string | null;
  checked_at: string | null;
}

export interface SandboxProfileCandidate {
  avd_name: string;
  config_path: string;
  system_image: string | null;
  android_api: string | null;
  android_version: string | null;
  architecture: string | null;
  play_store_enabled: boolean;
}

export interface SandboxProfile extends SandboxProfileCandidate {
  id: string;
  selected: boolean;
  approved_at: string | null;
  clean_snapshot_name: string | null;
  clean_snapshot_verified_at: string | null;
}

export interface SandboxWorkspace {
  state: SandboxState;
  installation_enabled: boolean;
  last_checked_at: string | null;
  host: {
    platform?: string;
    physical_memory_bytes?: number | null;
    free_disk_bytes?: number | null;
  };
  tool_versions: Record<string, string | null>;
  checks: SandboxCheck[];
  profiles: SandboxProfileCandidate[];
  selected_profile: SandboxProfile | null;
  summary: {
    passed: number;
    warning: number;
    blocked: number;
    not_checked: number;
  };
}

export interface SandboxResetJob {
  id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  progress: number;
  message: string;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

export type DynamicRunStatus =
  | "queued"
  | "preparing"
  | "running"
  | "collecting"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled"
  | "timed_out";

export interface DynamicCollector {
  name: string;
  status: "pending" | "running" | "completed" | "partial" | "failed";
  detail: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface DynamicEvent {
  id: string;
  event_type: string;
  category: string;
  source: string;
  confidence: "low" | "medium" | "high";
  claim_label: "Observed in sandbox";
  detail: Record<string, unknown>;
  observed_at: string;
}

export interface DynamicArtifact {
  id: string;
  artifact_type: string;
  filename: string;
  local_path: string;
  mime_type: string;
  sha256: string;
  file_size: number;
  claim_label: "Observed in sandbox";
  created_at: string;
}

export interface DynamicRun {
  id: string;
  sample_id: string;
  status: DynamicRunStatus;
  progress: number;
  message: string;
  error_code: string | null;
  error_message: string | null;
  package_name: string;
  launcher_activity: string | null;
  run_timeout_seconds: number;
  artifact_limit_bytes: number;
  cleanup_status: "pending" | "restoring" | "restored" | "failed";
  environment: Record<string, unknown>;
  summary: Record<string, unknown> | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  collectors: DynamicCollector[];
  events: DynamicEvent[];
  artifacts: DynamicArtifact[];
}

export interface DynamicSample {
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  apk_filename: string;
  sha256: string;
  static_status: AnalysisStepStatus;
  dynamic_status: AnalysisStepStatus;
  runs: DynamicRun[];
}

export interface DynamicWorkspace {
  sandbox_state: SandboxState;
  installation_enabled: boolean;
  samples: DynamicSample[];
  summary: {
    sample_count: number;
    run_count: number;
    active_count: number;
    observed_event_count: number;
  };
}

export type GuidedSessionStatus =
  | "waiting"
  | "starting"
  | "active"
  | "paused"
  | "stopping"
  | "stopped"
  | "timed_out"
  | "emergency_stopped"
  | "partial"
  | "failed";

export interface GuidedAction {
  id: string;
  action_type: string;
  detail: Record<string, unknown>;
  synthetic_value_key: string | null;
  result_status: "queued" | "completed" | "rejected" | "failed";
  result_detail: string | null;
  occurred_at: string;
  completed_at: string | null;
}

export interface GuidedEvent {
  id: string;
  event_type: string;
  category: string;
  source: string;
  confidence: "low" | "medium" | "high";
  claim_label: "Observed in guided sandbox";
  detail: Record<string, unknown>;
  observed_at: string;
}

export interface GuidedArtifact
  extends Omit<DynamicArtifact, "claim_label"> {
  claim_label: "Observed in guided sandbox";
}

export interface GuidedBookmark {
  id: string;
  action_id: string;
  artifact_id: string;
  title: string;
  note: string | null;
  created_at: string;
}

export interface GuidedSession {
  id: string;
  sample_id: string;
  status: GuidedSessionStatus;
  progress: number;
  message: string;
  package_name: string;
  launcher_activity: string | null;
  session_timeout_seconds: number;
  synthetic_profile: {
    label: string;
    values: Record<string, string>;
    contact: Record<string, string>;
    message: Record<string, string>;
    file: Record<string, string>;
    location: {
      label: string;
      latitude: number;
      longitude: number;
    };
  };
  consented_at: string;
  cleanup_status: "pending" | "restoring" | "restored" | "failed";
  error_code: string | null;
  error_message: string | null;
  summary: Record<string, unknown> | null;
  frame_available: boolean;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  actions: GuidedAction[];
  events: GuidedEvent[];
  artifacts: GuidedArtifact[];
  bookmarks: GuidedBookmark[];
}

export interface GuidedSample {
  sample_id: string;
  case_id: string;
  case_number: string;
  case_title: string;
  apk_filename: string;
  sha256: string;
  static_status: AnalysisStepStatus;
  dynamic_status: AnalysisStepStatus;
  sessions: GuidedSession[];
}

export interface GuidedWorkspace {
  sandbox_state: SandboxState;
  installation_enabled: boolean;
  samples: GuidedSample[];
  summary: {
    sample_count: number;
    session_count: number;
    active_count: number;
    action_count: number;
    bookmark_count: number;
  };
}

export interface GuidedActionInput {
  action_type:
    | "tap"
    | "swipe"
    | "back"
    | "home"
    | "synthetic_text"
    | "pause"
    | "resume"
    | "bookmark"
    | "note"
    | "stop"
    | "emergency_stop";
  x?: number;
  y?: number;
  start_x?: number;
  start_y?: number;
  end_x?: number;
  end_y?: number;
  duration_ms?: number;
  synthetic_value_key?: string;
  title?: string;
  note?: string;
}

export type GraphNodeType =
  | "case"
  | "sample"
  | "hash"
  | "package"
  | "certificate"
  | "indicator"
  | "finding"
  | "evidence";

export type GraphSourceFamily =
  | "case"
  | "static"
  | "dynamic"
  | "guided";

export type GraphReviewDisposition =
  | "unreviewed"
  | "confirmed"
  | "not_relevant"
  | "needs_expert"
  | "referred";

export interface GraphNodeRecord {
  id: string;
  node_type: GraphNodeType;
  label: string;
  secondary_label: string | null;
  redacted: boolean;
  metadata: Record<string, unknown>;
  first_observed_at: string;
  last_observed_at: string;
}

export interface GraphRelationshipSource {
  id: string;
  source_kind: string;
  source_family: GraphSourceFamily;
  source_record_id: string;
  evidence_label: string;
  artifact_id: string | null;
  local_path: string | null;
  occurred_at: string;
  detail: Record<string, unknown>;
}

export interface GraphRelationshipReview {
  case_id: string;
  case_number: string;
  disposition: GraphReviewDisposition;
  note: string | null;
  reviewed_by: string;
  reviewed_at: string;
  updated_at: string;
}

export interface GraphRelationship {
  id: string;
  source_node_id: string;
  target_node_id: string;
  relationship_type: string;
  relationship_class: "observed" | "inferred";
  confidence: "low" | "medium" | "high";
  basis: string;
  suppressed: boolean;
  suppression_reason: string | null;
  first_observed_at: string;
  last_observed_at: string;
  sources: GraphRelationshipSource[];
  reviews: GraphRelationshipReview[];
}

export interface GraphCase {
  id: string;
  case_number: string;
  title: string;
  case_status: CaseStatus;
}

export interface GraphWorkspace {
  generated_at: string;
  nodes: GraphNodeRecord[];
  relationships: GraphRelationship[];
  cases: GraphCase[];
  summary: {
    node_count: number;
    relationship_count: number;
    observed_count: number;
    inferred_count: number;
    suppressed_count: number;
    redacted_node_count: number;
  };
  guardrail: string;
}

export interface GraphFilters {
  caseId: string;
  source: "all" | GraphSourceFamily;
  confidence: "all" | "low" | "medium" | "high";
  observedFrom: string;
  observedTo: string;
  includeArchived: boolean;
  includeSuppressed: boolean;
}

export interface ElectronBridge {
  getBackendState: () => Promise<BackendState>;
  restartBackend: () => Promise<BackendState>;
  getPlatform: () => Promise<string>;
  selectApk: () => Promise<SelectedFile | null>;
  selectSupportingEvidence: () => Promise<SelectedFile[]>;
  openReportFile: (reportPath: string) => Promise<void>;
  showReportFile: (reportPath: string) => Promise<void>;
  onBackendStateChange: (
    callback: (state: BackendState) => void
  ) => () => void;
}

declare global {
  interface Window {
    apkAnalysis: ElectronBridge;
  }
}
