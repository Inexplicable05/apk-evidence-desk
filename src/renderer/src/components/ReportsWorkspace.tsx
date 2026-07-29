import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Clock3,
  ExternalLink,
  FileArchive,
  FileCode2,
  FileJson2,
  FileText,
  Fingerprint,
  FolderOpen,
  FolderSearch,
  History,
  LoaderCircle,
  PackageCheck,
  RefreshCw,
  ShieldCheck,
  Table2
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  generateCaseReport,
  loadReportWorkspace
} from "../api";
import type {
  ReportAvailability,
  ReportCase,
  ReportFile,
  ReportFileType,
  ReportVersion,
  ReportWorkspace
} from "../types";

interface ReportsWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialCaseId: string | null;
  onCreateCase: () => void;
  onOpenCase: (caseId: string) => void;
  onSelectCase: (caseId: string) => void;
}

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

const AVAILABILITY_LABELS: Record<ReportAvailability, string> = {
  available: "Available",
  outdated: "Outdated",
  superseded: "Superseded",
  failed: "Failed",
  generating: "Generating"
};

const FILE_LABELS: Record<ReportFileType, string> = {
  officer_pdf: "Officer PDF",
  technical_html: "Technical HTML",
  indicators_json: "Indicator JSON",
  indicators_csv: "Indicator CSV",
  snapshot_json: "Report snapshot",
  manifest_json: "Hash manifest",
  evidence_package_zip: "Evidence package"
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function FileIcon({ type }: { type: ReportFileType }) {
  if (type === "officer_pdf") return <FileText aria-hidden="true" />;
  if (type === "technical_html") return <FileCode2 aria-hidden="true" />;
  if (type === "indicators_csv") return <Table2 aria-hidden="true" />;
  if (type === "evidence_package_zip") return <PackageCheck aria-hidden="true" />;
  return <FileJson2 aria-hidden="true" />;
}

function CaseRail({
  cases,
  selectedCaseId,
  onSelect
}: {
  cases: ReportCase[];
  selectedCaseId: string | null;
  onSelect: (caseItem: ReportCase) => void;
}) {
  return (
    <aside className="report-case-rail" aria-label="Report case selection">
      <div className="report-rail-heading">
        <span>Cases</span>
        <strong>{cases.length}</strong>
      </div>
      {cases.map((caseItem) => {
        const latest = caseItem.reports[0];
        return (
          <button
            type="button"
            key={caseItem.case_id}
            className={`report-case-option ${
              caseItem.case_id === selectedCaseId ? "selected" : ""
            }`}
            onClick={() => onSelect(caseItem)}
          >
            <FileArchive aria-hidden="true" />
            <span>
              <small>{caseItem.case_number}</small>
              <strong>{caseItem.case_title}</strong>
              <span>
                {latest
                  ? `Version ${latest.version} · ${
                      AVAILABILITY_LABELS[latest.availability]
                    }`
                  : "No issued report"}
              </span>
            </span>
          </button>
        );
      })}
    </aside>
  );
}

function ReportFileRow({
  file,
  onOpen,
  onReveal
}: {
  file: ReportFile;
  onOpen: (file: ReportFile) => void;
  onReveal: (file: ReportFile) => void;
}) {
  return (
    <article className="report-file-row">
      <span className="report-file-icon">
        <FileIcon type={file.file_type} />
      </span>
      <div>
        <strong>{FILE_LABELS[file.file_type]}</strong>
        <span>{file.filename} · {formatBytes(file.file_size)}</span>
      </div>
      <code title={file.sha256}>{file.sha256.slice(0, 18)}...</code>
      <div className="report-file-actions">
        <button
          className="table-icon-button"
          type="button"
          title={`Open ${FILE_LABELS[file.file_type]}`}
          aria-label={`Open ${FILE_LABELS[file.file_type]}`}
          onClick={() => onOpen(file)}
        >
          <ExternalLink aria-hidden="true" />
        </button>
        <button
          className="table-icon-button"
          type="button"
          title={`Show ${FILE_LABELS[file.file_type]} in folder`}
          aria-label={`Show ${FILE_LABELS[file.file_type]} in folder`}
          onClick={() => onReveal(file)}
        >
          <FolderOpen aria-hidden="true" />
        </button>
      </div>
    </article>
  );
}

function ReportDetail({
  report,
  onOpenFile,
  onRevealFile
}: {
  report: ReportVersion;
  onOpenFile: (file: ReportFile) => void;
  onRevealFile: (file: ReportFile) => void;
}) {
  if (report.status === "failed") {
    return (
      <section className="report-detail report-failed-detail">
        <AlertTriangle aria-hidden="true" />
        <div>
          <p className="eyebrow">VERSION {report.version}</p>
          <h3>Generation failed</h3>
          <p>
            {report.error_message ??
              "The report worker did not complete this version."}
          </p>
          <span>
            This version number remains in the audit history. No partial files
            are presented as issued evidence.
          </span>
        </div>
      </section>
    );
  }

  return (
    <section className="report-detail" aria-labelledby="report-detail-title">
      <header>
        <div>
          <p className="eyebrow">ISSUED REPORT</p>
          <h3 id="report-detail-title">Version {report.version}</h3>
          <span>
            Generated by {report.generated_by} ·{" "}
            {DATE_FORMAT.format(new Date(report.generated_at))}
          </span>
        </div>
        <span className={`report-availability ${report.availability}`}>
          {AVAILABILITY_LABELS[report.availability]}
        </span>
      </header>

      {report.availability === "outdated" && (
        <div className="report-version-warning">
          <Clock3 aria-hidden="true" />
          <div>
            <strong>Evidence or review data changed after issuance</strong>
            <span>
              This version remains verifiable. Generate a new version to
              include current records.
            </span>
          </div>
        </div>
      )}
      {report.availability === "superseded" && (
        <div className="report-version-warning neutral">
          <History aria-hidden="true" />
          <div>
            <strong>Superseded by a newer report version</strong>
            <span>This issued version remains immutable and available.</span>
          </div>
        </div>
      )}

      <dl className="report-integrity-facts">
        <div>
          <dt>Snapshot schema</dt>
          <dd>{report.snapshot_schema_version}</dd>
        </div>
        <div>
          <dt>APK scope</dt>
          <dd>{report.sample_ids.length} selected</dd>
        </div>
        <div>
          <dt>Files</dt>
          <dd>{report.files.length} verified</dd>
        </div>
        <div>
          <dt>Completed</dt>
          <dd>
            {report.completed_at
              ? DATE_FORMAT.format(new Date(report.completed_at))
              : "In progress"}
          </dd>
        </div>
      </dl>

      <div className="report-hash-band">
        <Fingerprint aria-hidden="true" />
        <div>
          <span>Snapshot SHA-256</span>
          <code>{report.snapshot_sha256 ?? "Pending"}</code>
        </div>
        <div>
          <span>Evidence package SHA-256</span>
          <code>{report.package_sha256 ?? "Pending"}</code>
        </div>
      </div>

      <div className="report-subheading">
        <div>
          <h4>Issued files</h4>
          <span>Open locally or reveal the preserved copy</span>
        </div>
        <ShieldCheck aria-hidden="true" />
      </div>
      <div className="report-file-list">
        {report.files.map((file) => (
          <ReportFileRow
            key={file.id}
            file={file}
            onOpen={onOpenFile}
            onReveal={onRevealFile}
          />
        ))}
      </div>

      <div className="report-reproducibility-note">
        <CheckCircle2 aria-hidden="true" />
        <div>
          <strong>Immutable issued version</strong>
          <span>
            The snapshot, file manifest, and package hashes reproduce exactly
            what this version contained. Regeneration creates a new version.
          </span>
        </div>
      </div>
    </section>
  );
}

export function ReportsWorkspace({
  apiBaseUrl,
  serviceError,
  initialCaseId,
  onCreateCase,
  onOpenCase,
  onSelectCase
}: ReportsWorkspaceProps) {
  const [workspace, setWorkspace] = useState<ReportWorkspace | null>(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(
    initialCaseId
  );
  const [selectedSampleIds, setSelectedSampleIds] = useState<string[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);

  const reload = useCallback(async () => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await loadReportWorkspace(apiBaseUrl);
      setWorkspace(data);
      setSelectedCaseId((current) => {
        if (current && data.cases.some((item) => item.case_id === current)) {
          return current;
        }
        if (
          initialCaseId &&
          data.cases.some((item) => item.case_id === initialCaseId)
        ) {
          return initialCaseId;
        }
        return data.cases[0]?.case_id ?? null;
      });
    } catch (loadError) {
      setError(
        loadError instanceof Error
          ? loadError.message
          : "Report records could not be loaded."
      );
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, initialCaseId]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const selectedCase = useMemo(
    () =>
      workspace?.cases.find((item) => item.case_id === selectedCaseId) ?? null,
    [workspace, selectedCaseId]
  );

  useEffect(() => {
    if (!selectedCase) {
      setSelectedSampleIds([]);
      setSelectedReportId(null);
      return;
    }
    setSelectedSampleIds(selectedCase.samples.map((item) => item.sample_id));
    setSelectedReportId(selectedCase.reports[0]?.id ?? null);
  }, [selectedCase?.case_id]);

  useEffect(() => {
    if (
      selectedCase &&
      selectedReportId &&
      !selectedCase.reports.some((item) => item.id === selectedReportId)
    ) {
      setSelectedReportId(selectedCase.reports[0]?.id ?? null);
    }
  }, [selectedCase, selectedReportId]);

  const selectedReport =
    selectedCase?.reports.find((item) => item.id === selectedReportId) ?? null;

  const generate = async () => {
    if (!apiBaseUrl || !selectedCase || !selectedSampleIds.length) return;
    setGenerating(true);
    setError(null);
    try {
      const created = await generateCaseReport(
        apiBaseUrl,
        selectedCase.case_id,
        selectedSampleIds
      );
      await reload();
      setSelectedReportId(created.id);
    } catch (generationError) {
      setError(
        generationError instanceof Error
          ? generationError.message
          : "The report could not be generated."
      );
      await reload();
    } finally {
      setGenerating(false);
    }
  };

  const runFileAction = async (
    file: ReportFile,
    action: "open" | "reveal"
  ) => {
    setFileError(null);
    try {
      if (action === "open") {
        await window.apkAnalysis.openReportFile(file.local_path);
      } else {
        await window.apkAnalysis.showReportFile(file.local_path);
      }
    } catch (fileActionError) {
      setFileError(
        fileActionError instanceof Error
          ? fileActionError.message
          : "The local report file could not be opened."
      );
    }
  };

  if (serviceError && !apiBaseUrl) {
    return (
      <section className="workspace-error" role="alert">
        <AlertTriangle aria-hidden="true" />
        <h1>Local service unavailable</h1>
        <p>{serviceError}</p>
      </section>
    );
  }

  if (loading && !workspace) {
    return (
      <div className="workspace-loading" aria-live="polite">
        <RefreshCw className="spin" aria-hidden="true" />
        <span>Loading issued report records...</span>
      </div>
    );
  }

  if (!workspace?.cases.length) {
    return (
      <section className="reports-empty">
        <FileText aria-hidden="true" />
        <p className="eyebrow">REPORTS AND EVIDENCE EXPORT</p>
        <h1>No case evidence available</h1>
        <p>
          Create a case and preserve an APK before issuing a report. No sample
          preview or example report is shown.
        </p>
        <button className="primary-button" type="button" onClick={onCreateCase}>
          <FolderSearch aria-hidden="true" />
          Create case
        </button>
      </section>
    );
  }

  return (
    <section className="reports-page">
      <header className="page-header reports-header">
        <div>
          <p className="eyebrow">REPORTS AND EVIDENCE EXPORT</p>
          <h1>Issued reports</h1>
          <p>
            Generate immutable officer and technical records from preserved
            case evidence.
          </p>
        </div>
        <button
          className="secondary-button"
          type="button"
          onClick={() => void reload()}
          disabled={loading || generating}
        >
          <RefreshCw className={loading ? "spin" : ""} aria-hidden="true" />
          Refresh records
        </button>
      </header>

      {(error || fileError) && (
        <div className="case-error reports-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error ?? fileError}</span>
        </div>
      )}

      <div className="reports-workspace">
        <CaseRail
          cases={workspace.cases}
          selectedCaseId={selectedCaseId}
          onSelect={(caseItem) => {
            setSelectedCaseId(caseItem.case_id);
            onSelectCase(caseItem.case_id);
          }}
        />

        {selectedCase && (
          <div className="reports-results">
            <section className="report-summary" aria-label="Report summary">
              <div>
                <span>Cases</span>
                <strong>{workspace.summary.case_count}</strong>
              </div>
              <div>
                <span>Issued versions</span>
                <strong>{workspace.summary.report_version_count}</strong>
              </div>
              <div>
                <span>Outdated</span>
                <strong>{workspace.summary.outdated_count}</strong>
              </div>
              <div>
                <span>Ready cases</span>
                <strong>{workspace.summary.ready_case_count}</strong>
              </div>
            </section>

            <div className="report-case-bar">
              <div>
                <span>{selectedCase.case_number}</span>
                <strong>{selectedCase.case_title}</strong>
              </div>
              <button
                className="text-action"
                type="button"
                onClick={() => onOpenCase(selectedCase.case_id)}
              >
                Open case
                <ExternalLink aria-hidden="true" />
              </button>
            </div>

            <section className="report-generation-band">
              <div className="report-generation-heading">
                <div>
                  <h2>Generate a new version</h2>
                  <p>
                    Select the APK scope. Existing versions will remain
                    unchanged.
                  </p>
                </div>
                <button
                  className="primary-button"
                  type="button"
                  disabled={
                    generating ||
                    !selectedCase.evidence_available ||
                    !selectedSampleIds.length
                  }
                  onClick={() => void generate()}
                >
                  {generating ? (
                    <LoaderCircle className="spin" aria-hidden="true" />
                  ) : (
                    <PackageCheck aria-hidden="true" />
                  )}
                  {generating ? "Generating..." : "Generate report"}
                </button>
              </div>
              {!selectedCase.evidence_available && (
                <div className="report-storage-warning">
                  <AlertTriangle aria-hidden="true" />
                  The preserved evidence directory is unavailable.
                </div>
              )}
              <div className="report-sample-selector">
                {selectedCase.samples.map((sample) => (
                  <label key={sample.sample_id}>
                    <input
                      type="checkbox"
                      checked={selectedSampleIds.includes(sample.sample_id)}
                      onChange={(event) =>
                        setSelectedSampleIds((current) =>
                          event.target.checked
                            ? [...current, sample.sample_id]
                            : current.filter((id) => id !== sample.sample_id)
                        )
                      }
                    />
                    <span>
                      <strong>{sample.apk_filename}</strong>
                      <small>
                        Static {sample.static_status} · Dynamic{" "}
                        {sample.dynamic_status}
                      </small>
                    </span>
                  </label>
                ))}
              </div>
              <div className="report-output-contract">
                <ShieldCheck aria-hidden="true" />
                <span>
                  PDF, technical HTML, indicator JSON/CSV, source snapshot,
                  SHA-256 manifest, and ZIP package
                </span>
              </div>
            </section>

            <div className="report-history-workspace">
              <section className="report-version-list">
                <div className="report-subheading">
                  <div>
                    <h4>Version history</h4>
                    <span>{selectedCase.reports.length} records</span>
                  </div>
                  <History aria-hidden="true" />
                </div>
                {selectedCase.reports.length ? (
                  selectedCase.reports.map((report) => (
                    <button
                      type="button"
                      key={report.id}
                      className={`report-version-row ${
                        report.id === selectedReportId ? "selected" : ""
                      }`}
                      onClick={() => setSelectedReportId(report.id)}
                    >
                      <span className="report-version-mark">
                        {report.status === "failed" ? (
                          <AlertTriangle aria-hidden="true" />
                        ) : (
                          <Archive aria-hidden="true" />
                        )}
                      </span>
                      <span>
                        <strong>Version {report.version}</strong>
                        <small>
                          {DATE_FORMAT.format(new Date(report.generated_at))}
                        </small>
                      </span>
                      <span
                        className={`report-availability ${report.availability}`}
                      >
                        {AVAILABILITY_LABELS[report.availability]}
                      </span>
                    </button>
                  ))
                ) : (
                  <div className="report-history-empty">
                    <FileText aria-hidden="true" />
                    <strong>No report issued</strong>
                    <span>Generate the first immutable version above.</span>
                  </div>
                )}
              </section>

              {selectedReport ? (
                <ReportDetail
                  report={selectedReport}
                  onOpenFile={(file) => void runFileAction(file, "open")}
                  onRevealFile={(file) => void runFileAction(file, "reveal")}
                />
              ) : (
                <div className="report-detail-empty">
                  <FileText aria-hidden="true" />
                  <span>
                    Generated report files and verification hashes will appear
                    here.
                  </span>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
