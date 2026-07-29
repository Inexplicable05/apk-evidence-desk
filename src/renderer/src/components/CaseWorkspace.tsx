import { useState } from "react";
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  FolderOpen,
  FileText,
  ListChecks,
  MonitorPlay,
  Network,
  RadioTower,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  UserRoundCheck
} from "lucide-react";
import { useCaseDetail } from "../hooks/useCases";
import { CaseStatusLabel } from "./CaseStatus";
import { ConfirmCaseStatusDialog } from "./ConfirmCaseStatusDialog";

interface CaseWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  caseId: string;
  onBack: () => void;
  onAnalyzeSample: (sampleId: string) => void;
  onReviewFindings: (sampleId: string) => void;
  onReviewIndicators: (sampleId: string) => void;
  onOpenReports: (caseId: string) => void;
  onOpenDynamic: (sampleId: string) => void;
  onOpenGuided: (sampleId: string) => void;
  onOpenGraph: (caseId: string) => void;
}

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "long",
  timeStyle: "short"
});

export function CaseWorkspace({
  apiBaseUrl,
  serviceError,
  caseId,
  onBack,
  onAnalyzeSample,
  onReviewFindings,
  onReviewIndicators,
  onOpenReports,
  onOpenDynamic,
  onOpenGuided,
  onOpenGraph
}: CaseWorkspaceProps) {
  const detail = useCaseDetail(apiBaseUrl, caseId);
  const [busy, setBusy] = useState(false);
  const [confirmingStatus, setConfirmingStatus] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const changeArchiveStatus = async () => {
    if (!detail.caseDetail) {
      return;
    }
    setBusy(true);
    setActionError(null);
    try {
      await detail.archive(detail.caseDetail.case_status === "active");
      setConfirmingStatus(false);
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "The case could not be updated."
      );
    } finally {
      setBusy(false);
    }
  };

  if (serviceError && !apiBaseUrl) {
    return (
      <section className="workspace-error" role="alert">
        <AlertTriangle aria-hidden="true" />
        <h1>Local service unavailable</h1>
        <p>{serviceError}</p>
        <button className="secondary-button" type="button" onClick={onBack}>
          <ArrowLeft aria-hidden="true" />
          Cases
        </button>
      </section>
    );
  }

  if (detail.loading && !detail.caseDetail) {
    return (
      <div className="workspace-loading" aria-live="polite">
        <RefreshCw className="spin" aria-hidden="true" />
        <span>Opening case...</span>
      </div>
    );
  }

  if (detail.error || !detail.caseDetail) {
    return (
      <section className="workspace-error" role="alert">
        <AlertTriangle aria-hidden="true" />
        <h1>Case unavailable</h1>
        <p>{detail.error ?? "The requested case could not be found."}</p>
        <div>
          <button className="secondary-button" type="button" onClick={onBack}>
            <ArrowLeft aria-hidden="true" />
            Cases
          </button>
          <button
            className="primary-button"
            type="button"
            onClick={detail.reload}
          >
            <RefreshCw aria-hidden="true" />
            Retry
          </button>
        </div>
      </section>
    );
  }

  const caseItem = detail.caseDetail;

  return (
    <>
      <button className="back-button" type="button" onClick={onBack}>
        <ArrowLeft aria-hidden="true" />
        Cases
      </button>
      <header className="case-workspace-header">
        <div>
          <p className="eyebrow">{caseItem.case_number}</p>
          <h1>{caseItem.title}</h1>
          <p>
            {caseItem.officer_name}
            {caseItem.agency_unit ? `, ${caseItem.agency_unit}` : ""}
          </p>
        </div>
        <div className="workspace-header-actions">
          <CaseStatusLabel value={caseItem.case_status} />
          <button
            className="secondary-button"
            type="button"
            disabled={busy}
            onClick={() => setConfirmingStatus(true)}
          >
            {caseItem.case_status === "active" ? (
              <Archive aria-hidden="true" />
            ) : (
              <RotateCcw aria-hidden="true" />
            )}
            {caseItem.case_status === "active" ? "Archive" : "Restore"}
          </button>
        </div>
      </header>

      {actionError && (
        <div className="case-error" role="alert">
          <span>{actionError}</span>
        </div>
      )}

      {caseItem.evidence_status === "missing" && (
        <section className="evidence-warning" role="alert">
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>Evidence folder unavailable</strong>
            <p>The stored case record is intact, but its evidence path is missing.</p>
          </div>
        </section>
      )}

      <section className="workspace-statuses" aria-label="Analysis availability">
        <div>
          <span>Overall</span>
          <CaseStatusLabel value={caseItem.overall_analysis_status} />
        </div>
        <div>
          <span>Static analysis</span>
          <CaseStatusLabel value={caseItem.static_status} />
        </div>
        <div>
          <span>Dynamic analysis</span>
          <CaseStatusLabel value={caseItem.dynamic_status} />
        </div>
        <div>
          <span>Report</span>
          <CaseStatusLabel value={caseItem.report_status} />
        </div>
      </section>

      <section className="case-record" aria-labelledby="case-record-heading">
        <div className="section-heading">
          <div>
            <h2 id="case-record-heading">Case record</h2>
            <p>Created {DATE_FORMAT.format(new Date(caseItem.created_at))}</p>
          </div>
          <span>{caseItem.sample_count} APK</span>
        </div>

        {caseItem.samples.length === 0 ? (
          <div className="workspace-sample-empty">
            <FolderOpen aria-hidden="true" />
            <div>
              <h3>No APK attached</h3>
              <p>No APK evidence is associated with this case.</p>
            </div>
          </div>
        ) : (
          <div className="case-table-wrap">
            <table className="case-table sample-table">
              <thead>
                <tr>
                  <th>APK file</th>
                  <th>SHA-256</th>
                  <th>Static</th>
                  <th>Dynamic</th>
                  <th>Report</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {caseItem.samples.map((sample) => (
                  <tr key={sample.id}>
                    <td className="cell-primary">{sample.apk_filename}</td>
                    <td>
                      <code title={sample.sha256}>
                        {sample.sha256.slice(0, 16)}...
                      </code>
                    </td>
                    <td>
                      <CaseStatusLabel value={sample.static_status} />
                    </td>
                    <td>
                      <CaseStatusLabel value={sample.dynamic_status} />
                    </td>
                    <td>
                      <CaseStatusLabel value={sample.report_status} />
                    </td>
                    <td>
                      <div className="table-action-group">
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Run ${sample.apk_filename} in sandbox`}
                          title="Open automated dynamic runs"
                          onClick={() => onOpenDynamic(sample.id)}
                        >
                          <MonitorPlay aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Guide ${sample.apk_filename} in sandbox`}
                          title="Open guided dynamic session"
                          onClick={() => onOpenGuided(sample.id)}
                        >
                          <UserRoundCheck aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Open evidence graph for ${caseItem.case_number}`}
                          title="Open evidence graph"
                          onClick={() => onOpenGraph(caseItem.id)}
                        >
                          <Network aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Analyze ${sample.apk_filename}`}
                          title="Open static analysis"
                          onClick={() => onAnalyzeSample(sample.id)}
                        >
                          <ScanSearch aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Review findings for ${sample.apk_filename}`}
                          title="Review findings"
                          onClick={() => onReviewFindings(sample.id)}
                        >
                          <ListChecks aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Review indicators for ${sample.apk_filename}`}
                          title="Review indicators"
                          onClick={() => onReviewIndicators(sample.id)}
                        >
                          <RadioTower aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          aria-label={`Open reports for ${caseItem.case_number}`}
                          title="Open reports"
                          onClick={() => onOpenReports(caseItem.id)}
                        >
                          <FileText aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {confirmingStatus && (
        <ConfirmCaseStatusDialog
          target={caseItem}
          busy={busy}
          onCancel={() => setConfirmingStatus(false)}
          onConfirm={() => void changeArchiveStatus()}
        />
      )}
    </>
  );
}
