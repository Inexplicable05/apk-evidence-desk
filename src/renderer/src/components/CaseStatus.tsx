import type {
  AnalysisStepStatus,
  CaseStatus,
  OverallAnalysisStatus,
  ReportStatus
} from "../types";

type StatusValue =
  | AnalysisStepStatus
  | CaseStatus
  | OverallAnalysisStatus
  | ReportStatus;

const LABELS: Record<StatusValue, string> = {
  active: "Active",
  archived: "Archived",
  not_started: "Not started",
  queued: "Queued",
  running: "Running",
  partial: "Partial",
  completed: "Completed",
  failed: "Failed",
  in_progress: "In progress",
  needs_review: "Needs review",
  not_available: "Not available",
  available: "Available",
  outdated: "Outdated"
};

interface CaseStatusProps {
  value: StatusValue;
}

export function CaseStatusLabel({ value }: CaseStatusProps) {
  return (
    <span className={`case-status ${value.replace("_", "-")}`}>
      {LABELS[value]}
    </span>
  );
}

export function statusLabel(value: StatusValue): string {
  return LABELS[value];
}
