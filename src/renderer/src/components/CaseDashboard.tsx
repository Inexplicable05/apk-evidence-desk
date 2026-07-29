import { useState } from "react";
import {
  Archive,
  ChevronLeft,
  ChevronRight,
  FilePlus2,
  FolderOpen,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal
} from "lucide-react";
import { useCases } from "../hooks/useCases";
import type {
  CaseStatus,
  CaseSummary,
  OverallAnalysisStatus
} from "../types";
import { CaseStatusLabel } from "./CaseStatus";
import { ConfirmCaseStatusDialog } from "./ConfirmCaseStatusDialog";

interface CaseDashboardProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  onOpenCase: (caseId: string) => void;
  onCreateCase: () => void;
  onOpenSandbox: () => void;
}

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

export function CaseDashboard({
  apiBaseUrl,
  serviceError,
  onOpenCase,
  onCreateCase,
  onOpenSandbox
}: CaseDashboardProps) {
  const [query, setQuery] = useState("");
  const [caseStatus, setCaseStatus] = useState<CaseStatus | "all">("active");
  const [analysisStatus, setAnalysisStatus] = useState<
    OverallAnalysisStatus | "all"
  >("all");
  const [page, setPage] = useState(1);
  const [statusTarget, setStatusTarget] = useState<CaseSummary | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const cases = useCases(apiBaseUrl, {
    query,
    caseStatus,
    analysisStatus,
    page
  });
  const hasFilters =
    query.trim().length > 0 ||
    caseStatus !== "active" ||
    analysisStatus !== "all";
  const pageCount = Math.max(1, Math.ceil(cases.total / 50));

  const clearFilters = () => {
    setQuery("");
    setCaseStatus("active");
    setAnalysisStatus("all");
    setPage(1);
  };

  const confirmStatusChange = async () => {
    if (!statusTarget) {
      return;
    }
    setStatusBusy(true);
    setActionError(null);
    try {
      await cases.archive(statusTarget.id, statusTarget.case_status === "active");
      setStatusTarget(null);
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "The case could not be updated."
      );
    } finally {
      setStatusBusy(false);
    }
  };

  return (
    <>
      <header className="page-header cases-header">
        <div>
          <p className="eyebrow">CASE MANAGEMENT</p>
          <h1>Cases</h1>
          <p className="page-summary">Local investigation records</p>
        </div>
        <button className="primary-button" type="button" onClick={onCreateCase}>
          <FilePlus2 aria-hidden="true" />
          New case
        </button>
      </header>

      <section className="case-counts" aria-label="Case status totals">
        <div>
          <span>Active</span>
          <strong>{cases.counts.active}</strong>
        </div>
        <div>
          <span>In progress</span>
          <strong>{cases.counts.in_progress}</strong>
        </div>
        <div>
          <span>Needs review</span>
          <strong>{cases.counts.needs_review}</strong>
        </div>
        <div>
          <span>Archived</span>
          <strong>{cases.counts.archived}</strong>
        </div>
      </section>

      <button
        className={`case-sandbox-status ${
          cases.sandboxInstallationEnabled ? "ready" : "blocked"
        }`}
        type="button"
        onClick={onOpenSandbox}
      >
        <ShieldCheck aria-hidden="true" />
        <span>
          <strong>Dynamic sandbox</strong>
          <span>
            {cases.sandboxInstallationEnabled
              ? "Ready for isolated execution"
              : cases.sandboxState === "not_checked"
                ? "Safety checks not run"
                : "Blocked until safety checks pass"}
          </span>
        </span>
        <span>{cases.sandboxState.replace("_", " ")}</span>
      </button>

      <section className="case-tools" aria-label="Case search and filters">
        <label className="search-field">
          <Search aria-hidden="true" />
          <span className="sr-only">
            Search by case, officer, APK, or SHA-256
          </span>
          <input
            type="search"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setPage(1);
            }}
            placeholder="Search case, APK, or hash"
          />
        </label>
        <label className="select-field">
          <span>Case status</span>
          <select
            value={caseStatus}
            onChange={(event) => {
              setCaseStatus(event.target.value as CaseStatus | "all");
              setPage(1);
            }}
          >
            <option value="active">Active</option>
            <option value="archived">Archived</option>
            <option value="all">All cases</option>
          </select>
        </label>
        <label className="select-field">
          <span>Analysis</span>
          <select
            value={analysisStatus}
            onChange={(event) => {
              setAnalysisStatus(
                event.target.value as OverallAnalysisStatus | "all"
              );
              setPage(1);
            }}
          >
            <option value="all">All statuses</option>
            <option value="not_started">Not started</option>
            <option value="in_progress">In progress</option>
            <option value="needs_review">Needs review</option>
            <option value="completed">Completed</option>
          </select>
        </label>
      </section>

      {(serviceError || cases.error || actionError) && (
        <section className="case-error" role="alert">
          <span>{actionError ?? cases.error ?? serviceError}</span>
          <button
            className="icon-button"
            type="button"
            onClick={cases.reload}
            aria-label="Retry loading cases"
            title="Retry loading cases"
          >
            <RefreshCw aria-hidden="true" />
          </button>
        </section>
      )}

      <section className="case-results" aria-busy={cases.loading}>
        {serviceError && !apiBaseUrl ? (
          <div className="case-empty">
            <RefreshCw aria-hidden="true" />
            <h2>Local service unavailable</h2>
            <p>Restart the local service from System Overview.</p>
          </div>
        ) : cases.loading && cases.items.length === 0 ? (
          <div className="case-loading" aria-live="polite">
            <RefreshCw className="spin" aria-hidden="true" />
            <span>Loading cases...</span>
          </div>
        ) : cases.items.length === 0 ? (
          <div className="case-empty">
            {hasFilters ? (
              <>
                <SlidersHorizontal aria-hidden="true" />
                <h2>No cases match these filters</h2>
                <p>Change or clear the current search and status filters.</p>
                <button
                  className="secondary-button"
                  type="button"
                  onClick={clearFilters}
                >
                  Clear filters
                </button>
              </>
            ) : (
              <>
                <FolderOpen aria-hidden="true" />
                <h2>No cases yet</h2>
                <p>The first local case will appear here after intake.</p>
                <button
                  className="primary-button"
                  type="button"
                  onClick={onCreateCase}
                >
                  <FilePlus2 aria-hidden="true" />
                  Open case intake
                </button>
              </>
            )}
          </div>
        ) : (
          <div className="case-table-wrap">
            <table className="case-table">
              <thead>
                <tr>
                  <th>Case</th>
                  <th>APK evidence</th>
                  <th>Analysis</th>
                  <th>Static</th>
                  <th>Dynamic</th>
                  <th>Report</th>
                  <th>Updated</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {cases.items.map((caseItem) => (
                  <tr key={caseItem.id}>
                    <td>
                      <button
                        className="case-link"
                        type="button"
                        onClick={() => onOpenCase(caseItem.id)}
                      >
                        <strong>{caseItem.case_number}</strong>
                        <span>{caseItem.title}</span>
                      </button>
                    </td>
                    <td>
                      <span className="cell-primary">
                        {caseItem.sample_count === 0
                          ? "No APK attached"
                          : caseItem.sample_count === 1
                            ? caseItem.primary_apk_filename
                            : `${caseItem.sample_count} APK files`}
                      </span>
                      {caseItem.primary_sha256 && (
                        <code title={caseItem.primary_sha256}>
                          {caseItem.primary_sha256.slice(0, 12)}...
                        </code>
                      )}
                    </td>
                    <td>
                      <CaseStatusLabel
                        value={caseItem.overall_analysis_status}
                      />
                    </td>
                    <td>
                      <CaseStatusLabel value={caseItem.static_status} />
                    </td>
                    <td>
                      <CaseStatusLabel value={caseItem.dynamic_status} />
                    </td>
                    <td>
                      <CaseStatusLabel value={caseItem.report_status} />
                    </td>
                    <td>
                      <time dateTime={caseItem.updated_at}>
                        {DATE_FORMAT.format(new Date(caseItem.updated_at))}
                      </time>
                    </td>
                    <td>
                      <div className="row-actions">
                        <button
                          className="table-icon-button"
                          type="button"
                          onClick={() => onOpenCase(caseItem.id)}
                          aria-label={`Open ${caseItem.case_number}`}
                          title="Open case"
                        >
                          <FolderOpen aria-hidden="true" />
                        </button>
                        <button
                          className="table-icon-button"
                          type="button"
                          onClick={() => setStatusTarget(caseItem)}
                          aria-label={`${
                            caseItem.case_status === "active"
                              ? "Archive"
                              : "Restore"
                          } ${caseItem.case_number}`}
                          title={
                            caseItem.case_status === "active"
                              ? "Archive case"
                              : "Restore case"
                          }
                        >
                          {caseItem.case_status === "active" ? (
                            <Archive aria-hidden="true" />
                          ) : (
                            <RotateCcw aria-hidden="true" />
                          )}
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

      {cases.total > 0 && (
        <footer className="case-pagination">
          <span>
            Page {page} of {pageCount} · {cases.total} cases
          </span>
          <div>
            <button
              className="icon-button"
              type="button"
              disabled={page <= 1 || cases.loading}
              onClick={() => setPage((current) => current - 1)}
              aria-label="Previous page"
              title="Previous page"
            >
              <ChevronLeft aria-hidden="true" />
            </button>
            <button
              className="icon-button"
              type="button"
              disabled={page >= pageCount || cases.loading}
              onClick={() => setPage((current) => current + 1)}
              aria-label="Next page"
              title="Next page"
            >
              <ChevronRight aria-hidden="true" />
            </button>
          </div>
        </footer>
      )}

      {statusTarget && (
        <ConfirmCaseStatusDialog
          target={statusTarget}
          busy={statusBusy}
          onCancel={() => setStatusTarget(null)}
          onConfirm={() => void confirmStatusChange()}
        />
      )}
    </>
  );
}
