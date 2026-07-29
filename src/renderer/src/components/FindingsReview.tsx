import {
  AlertTriangle,
  ChevronRight,
  CircleHelp,
  ClipboardCheck,
  FileArchive,
  Fingerprint,
  Gauge,
  Info,
  ListChecks,
  LoaderCircle,
  RefreshCw,
  RotateCcw,
  Save,
  ScanSearch,
  Search,
  ShieldAlert,
  ShieldCheck
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useState
} from "react";
import {
  loadFindingSamples,
  recalculateFindings,
  saveFindingReview
} from "../api";
import type {
  FindingDisposition,
  FindingSample,
  FindingSeverity,
  RiskFinding,
  RiskLevel,
  RiskSnapshot
} from "../types";
import { CaseStatusLabel } from "./CaseStatus";

interface FindingsReviewProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialSampleId: string | null;
  onCreateCase: () => void;
  onOpenCase: (caseId: string) => void;
  onOpenStatic: (sampleId: string) => void;
  onSelectSample: (sampleId: string) => void;
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3
};

const RISK_LABELS: Record<RiskLevel, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
  needs_expert_review: "Needs Expert Review"
};

const DISPOSITION_LABELS: Record<FindingDisposition, string> = {
  unreviewed: "Unreviewed",
  relevant: "Relevant to case",
  not_relevant: "Not relevant",
  needs_expert: "Needs expert",
  referred: "Referred"
};

function formatBytes(bytes: number | null): string {
  if (bytes === null) {
    return "Size unavailable";
  }
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function findingClaim(finding: RiskFinding): string {
  return finding.analysis_type === "dynamic" &&
    finding.claim_status === "observed"
    ? "Observed behavior"
    : "Possible static capability";
}

function contributionFormula(finding: RiskFinding): string {
  const base = { low: 10, medium: 30, high: 60, critical: 100 }[
    finding.severity
  ];
  const confidence = { low: 30, medium: 60, high: 100 }[
    finding.confidence
  ];
  const analysis =
    finding.analysis_type === "dynamic" && finding.claim_status === "observed"
      ? 100
      : 75;
  return `${base} base x ${confidence}% confidence x ${analysis}% ${
    analysis === 100 ? "observed behavior" : "static capability"
  } = ${finding.score_contribution} points`;
}

function RiskSummary({ snapshot }: { snapshot: RiskSnapshot }) {
  return (
    <section className={`risk-summary ${snapshot.overall_risk}`}>
      <div className="risk-level">
        <Gauge aria-hidden="true" />
        <div>
          <span>Explainable risk result</span>
          <strong>{RISK_LABELS[snapshot.overall_risk]}</strong>
        </div>
      </div>
      <div className="risk-stat">
        <span>Weighted evidence</span>
        <strong>{snapshot.risk_points} points</strong>
      </div>
      <div className="risk-stat">
        <span>Rule set</span>
        <strong>Version {snapshot.rule_set_version}</strong>
      </div>
      <div className="risk-stat">
        <span>Evidence set</span>
        <code title={snapshot.evidence_fingerprint}>
          {snapshot.evidence_fingerprint.slice(0, 12)}...
        </code>
      </div>
      <div className="risk-explanation">
        <Info aria-hidden="true" />
        <div>
          {snapshot.explanation.map((line) => (
            <p key={line}>{line}</p>
          ))}
          {snapshot.overall_risk === "low" && (
            <p>
              Low means no configured medium-or-higher rule matched the
              available evidence. It does not declare the APK safe.
            </p>
          )}
        </div>
      </div>
    </section>
  );
}

function FindingRow({
  finding,
  selected,
  onSelect
}: {
  finding: RiskFinding;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      className={`finding-row ${selected ? "selected" : ""}`}
      onClick={onSelect}
    >
      <div className={`finding-severity-mark ${finding.severity}`}>
        <ShieldAlert aria-hidden="true" />
      </div>
      <div className="finding-row-main">
        <span>{finding.category}</span>
        <strong>{finding.title}</strong>
        <small>{findingClaim(finding)}</small>
      </div>
      <div className="finding-row-meta">
        <span className={`severity-badge ${finding.severity}`}>
          {finding.severity}
        </span>
        <span>{finding.confidence} confidence</span>
        <span className={`disposition-badge ${finding.review.disposition}`}>
          {DISPOSITION_LABELS[finding.review.disposition]}
        </span>
      </div>
      <ChevronRight aria-hidden="true" />
    </button>
  );
}

function FindingDetail({
  finding,
  caseArchived,
  saving,
  onSave
}: {
  finding: RiskFinding;
  caseArchived: boolean;
  saving: boolean;
  onSave: (
    finding: RiskFinding,
    disposition: FindingDisposition,
    note: string | null
  ) => Promise<void>;
}) {
  const [disposition, setDisposition] = useState<FindingDisposition>(
    finding.review.disposition
  );
  const [note, setNote] = useState(finding.review.note ?? "");

  useEffect(() => {
    setDisposition(finding.review.disposition);
    setNote(finding.review.note ?? "");
  }, [finding]);

  return (
    <section className="finding-detail" aria-labelledby="finding-detail-title">
      <header>
        <div>
          <span>{finding.category}</span>
          <h3 id="finding-detail-title">{finding.title}</h3>
        </div>
        <div className="finding-detail-badges">
          <span className={`severity-badge ${finding.severity}`}>
            {finding.severity}
          </span>
          <span className="claim-status">{findingClaim(finding)}</span>
        </div>
      </header>

      <div className="finding-language-grid">
        <div>
          <span>Why this matters</span>
          <p>{finding.why_it_matters}</p>
        </div>
        <div>
          <span>Recommended next step</span>
          <p>{finding.recommended_next_step}</p>
        </div>
      </div>

      <div className="finding-score-line">
        <Gauge aria-hidden="true" />
        <div>
          <strong>Score contribution</strong>
          <span>{contributionFormula(finding)}</span>
        </div>
      </div>

      {finding.evidence_conflict && (
        <div className="finding-conflict" role="status">
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>Analysis tools disagree</strong>
            <span>{finding.conflict_note}</span>
          </div>
        </div>
      )}

      <section className="finding-evidence">
        <div className="finding-subheading">
          <div>
            <h4>Supporting evidence</h4>
            <span>{finding.sources.length} preserved source record(s)</span>
          </div>
          <Fingerprint aria-hidden="true" />
        </div>
        <div className="finding-source-list">
          {finding.sources.map((source) => (
            <article key={source.evidence_id}>
              <div>
                <strong>{source.display_name}</strong>
                <code title={source.value_summary}>{source.value_summary}</code>
              </div>
              <dl>
                <div>
                  <dt>Claim</dt>
                  <dd>{source.claim_label}</dd>
                </div>
                <div>
                  <dt>Tool</dt>
                  <dd>{source.tool_name} {source.tool_version}</dd>
                </div>
                <div>
                  <dt>Artifact</dt>
                  <dd>{source.artifact_type}</dd>
                </div>
                <div>
                  <dt>Artifact SHA-256</dt>
                  <dd>
                    <code title={source.artifact_sha256}>
                      {source.artifact_sha256.slice(0, 16)}...
                    </code>
                  </dd>
                </div>
              </dl>
            </article>
          ))}
        </div>
      </section>

      <form
        className="finding-review-form"
        onSubmit={(event) => {
          event.preventDefault();
          void onSave(finding, disposition, note.trim() || null);
        }}
      >
        <div className="finding-subheading">
          <div>
            <h4>Case officer review</h4>
            <span>
              {finding.review.reviewed_by
                ? `Last recorded by ${finding.review.reviewed_by}`
                : "No review decision has been recorded"}
            </span>
          </div>
          <ClipboardCheck aria-hidden="true" />
        </div>
        {caseArchived && (
          <div className="review-locked">
            <AlertTriangle aria-hidden="true" />
            Restore this case before changing its review decision.
          </div>
        )}
        <div className="review-fields">
          <label>
            <span>Disposition</span>
            <select
              value={disposition}
              disabled={caseArchived || saving}
              onChange={(event) =>
                setDisposition(event.target.value as FindingDisposition)
              }
            >
              {Object.entries(DISPOSITION_LABELS).map(([value, label]) => (
                <option value={value} key={value}>{label}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Review note</span>
            <textarea
              value={note}
              maxLength={2000}
              disabled={caseArchived || saving}
              onChange={(event) => setNote(event.target.value)}
              placeholder="Record case relevance, limitations, or referral details"
            />
          </label>
        </div>
        <div className="review-actions">
          <span>{note.length}/2000</span>
          <button
            className="primary-button"
            type="submit"
            disabled={caseArchived || saving}
          >
            {saving ? (
              <LoaderCircle className="spin" aria-hidden="true" />
            ) : (
              <Save aria-hidden="true" />
            )}
            Save review
          </button>
        </div>
      </form>
    </section>
  );
}

export function FindingsReview({
  apiBaseUrl,
  serviceError,
  initialSampleId,
  onCreateCase,
  onOpenCase,
  onOpenStatic,
  onSelectSample
}: FindingsReviewProps) {
  const [samples, setSamples] = useState<FindingSample[]>([]);
  const [selectedId, setSelectedId] = useState(initialSampleId);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [recalculating, setRecalculating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [disposition, setDisposition] = useState("all");

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!apiBaseUrl) {
        setLoading(false);
        return;
      }
      try {
        const response = await loadFindingSamples(apiBaseUrl, signal);
        setSamples(response.samples);
        setSelectedId((current) => {
          if (
            initialSampleId &&
            response.samples.some(
              (sample) => sample.sample_id === initialSampleId
            )
          ) {
            return initialSampleId;
          }
          if (
            current &&
            response.samples.some((sample) => sample.sample_id === current)
          ) {
            return current;
          }
          return response.samples[0]?.sample_id ?? null;
        });
        setError(null);
      } catch (loadError) {
        if (
          !(loadError instanceof DOMException && loadError.name === "AbortError")
        ) {
          setError(
            loadError instanceof Error
              ? loadError.message
              : "Findings could not be loaded."
          );
        }
      } finally {
        setLoading(false);
      }
    },
    [apiBaseUrl, initialSampleId]
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const selected = useMemo(
    () => samples.find((sample) => sample.sample_id === selectedId) ?? null,
    [samples, selectedId]
  );
  const snapshot = selected?.snapshot ?? null;
  const categories = useMemo(
    () =>
      Array.from(
        new Set(snapshot?.findings.map((finding) => finding.category) ?? [])
      ).sort(),
    [snapshot]
  );
  const filteredFindings = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return [...(snapshot?.findings ?? [])]
      .filter((finding) => {
        const searchable = [
          finding.title,
          finding.category,
          finding.why_it_matters,
          finding.recommended_next_step,
          ...finding.sources.flatMap((source) => [
            source.display_name,
            source.value_summary,
            source.tool_name
          ])
        ].join(" ").toLowerCase();
        return (
          (!normalizedQuery || searchable.includes(normalizedQuery)) &&
          (category === "all" || finding.category === category) &&
          (severity === "all" || finding.severity === severity) &&
          (disposition === "all" ||
            finding.review.disposition === disposition)
        );
      })
      .sort(
        (left, right) =>
          SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity] ||
          left.title.localeCompare(right.title)
      );
  }, [snapshot, query, category, severity, disposition]);

  useEffect(() => {
    if (
      selectedFindingId &&
      filteredFindings.some((finding) => finding.id === selectedFindingId)
    ) {
      return;
    }
    setSelectedFindingId(filteredFindings[0]?.id ?? null);
  }, [filteredFindings, selectedFindingId]);

  const selectedFinding =
    filteredFindings.find((finding) => finding.id === selectedFindingId) ??
    null;
  const canRecalculate = Boolean(
    selected &&
    ["partial", "completed"].includes(selected.static_status) &&
    ["partial", "completed"].includes(selected.latest_job_status ?? "")
  );

  async function recalculate() {
    if (!apiBaseUrl || !selected || !canRecalculate) {
      return;
    }
    setRecalculating(true);
    setError(null);
    try {
      const nextSnapshot = await recalculateFindings(
        apiBaseUrl,
        selected.sample_id
      );
      setSamples((current) =>
        current.map((sample) =>
          sample.sample_id === selected.sample_id
            ? { ...sample, snapshot: nextSnapshot, snapshot_stale: false }
            : sample
        )
      );
      setSelectedFindingId(nextSnapshot.findings[0]?.id ?? null);
    } catch (recalculateError) {
      setError(
        recalculateError instanceof Error
          ? recalculateError.message
          : "Findings could not be recalculated."
      );
    } finally {
      setRecalculating(false);
    }
  }

  async function saveReview(
    finding: RiskFinding,
    nextDisposition: FindingDisposition,
    note: string | null
  ) {
    if (!apiBaseUrl || !selected) {
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const review = await saveFindingReview(
        apiBaseUrl,
        finding.id,
        nextDisposition,
        note
      );
      setSamples((current) =>
        current.map((sample) =>
          sample.sample_id !== selected.sample_id || !sample.snapshot
            ? sample
            : {
                ...sample,
                snapshot: {
                  ...sample.snapshot,
                  findings: sample.snapshot.findings.map((item) =>
                    item.id === finding.id ? { ...item, review } : item
                  )
                }
              }
        )
      );
    } catch (reviewError) {
      setError(
        reviewError instanceof Error
          ? reviewError.message
          : "The finding review could not be saved."
      );
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return (
      <div className="workspace-loading" aria-live="polite">
        <LoaderCircle className="spin" aria-hidden="true" />
        <span>Building evidence-linked findings...</span>
      </div>
    );
  }

  if (!samples.length) {
    return (
      <section className="findings-empty">
        <ListChecks aria-hidden="true" />
        <p className="eyebrow">Findings and risk review</p>
        <h1>No APK evidence available</h1>
        <p>Create a case and preserve an APK before reviewing findings.</p>
        <button className="primary-button" type="button" onClick={onCreateCase}>
          <FileArchive aria-hidden="true" />
          New case
        </button>
      </section>
    );
  }

  return (
    <section className="findings-page">
      <header className="page-header findings-header">
        <div>
          <p className="eyebrow">Evidence interpretation</p>
          <h1>Findings and risk review</h1>
          <p>Plain-language conclusions linked to preserved technical evidence.</p>
        </div>
        <div className="workspace-header-actions">
          <button
            className="secondary-button"
            type="button"
            disabled={recalculating || saving}
            onClick={() => void load()}
          >
            <RefreshCw aria-hidden="true" />
            Refresh
          </button>
          <button
            className="primary-button"
            type="button"
            disabled={!canRecalculate || recalculating || saving}
            onClick={() => void recalculate()}
          >
            {recalculating ? (
              <LoaderCircle className="spin" aria-hidden="true" />
            ) : (
              <RotateCcw aria-hidden="true" />
            )}
            Recalculate
          </button>
        </div>
      </header>

      {(error || serviceError) && (
        <div className="case-error findings-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error || serviceError}</span>
        </div>
      )}

      <div className="findings-workspace">
        <aside className="sample-browser" aria-label="APK samples">
          <div className="sample-browser-heading">
            <span>Preserved APKs</span>
            <strong>{samples.length}</strong>
          </div>
          <div>
            {samples.map((sample) => (
              <button
                type="button"
                className={sample.sample_id === selectedId ? "active" : ""}
                onClick={() => {
                  setSelectedId(sample.sample_id);
                  setSelectedFindingId(null);
                  setQuery("");
                  setCategory("all");
                  setSeverity("all");
                  setDisposition("all");
                  onSelectSample(sample.sample_id);
                }}
                key={sample.sample_id}
              >
                <FileArchive aria-hidden="true" />
                <div>
                  <strong>{sample.apk_filename}</strong>
                  <span>{sample.case_number}</span>
                  <small>{formatBytes(sample.file_size)}</small>
                </div>
                <ChevronRight aria-hidden="true" />
              </button>
            ))}
          </div>
        </aside>

        {selected && (
          <div className="findings-results">
            <div className="selected-sample-heading">
              <div>
                <span>{selected.case_number}</span>
                <h2>{selected.apk_filename}</h2>
                <code title={selected.sha256}>{selected.sha256}</code>
              </div>
              <div>
                <CaseStatusLabel value={selected.static_status} />
                <button
                  className="table-icon-button"
                  type="button"
                  title="Open case"
                  aria-label={`Open case ${selected.case_number}`}
                  onClick={() => onOpenCase(selected.case_id)}
                >
                  <ClipboardCheck aria-hidden="true" />
                </button>
              </div>
            </div>

            {selected.snapshot_stale && (
              <div className="findings-warning" role="status">
                <AlertTriangle aria-hidden="true" />
                <div>
                  <strong>Previous findings are out of date</strong>
                  <span>
                    A newer analysis state exists. Complete it before
                    recalculating this risk result.
                  </span>
                </div>
              </div>
            )}

            {!snapshot && (
              <div className="findings-awaiting">
                {selected.static_status === "failed" ? (
                  <AlertTriangle aria-hidden="true" />
                ) : selected.static_status === "queued" ||
                  selected.static_status === "running" ? (
                  <LoaderCircle className="spin" aria-hidden="true" />
                ) : (
                  <ScanSearch aria-hidden="true" />
                )}
                <h3>
                  {selected.static_status === "failed"
                    ? "Static analysis needs attention"
                    : selected.static_status === "queued" ||
                        selected.static_status === "running"
                      ? "Static analysis is still running"
                      : "Static analysis is required"}
                </h3>
                <p>
                  Findings are generated only from preserved analysis evidence.
                </p>
                <button
                  className="primary-button"
                  type="button"
                  onClick={() => onOpenStatic(selected.sample_id)}
                >
                  <ScanSearch aria-hidden="true" />
                  Open static analysis
                </button>
              </div>
            )}

            {snapshot && (
              <>
                {snapshot.coverage_status === "partial" && (
                  <div className="findings-warning" role="status">
                    <AlertTriangle aria-hidden="true" />
                    <div>
                      <strong>Risk result uses partial analysis</strong>
                      <span>
                        {snapshot.coverage_note ||
                          "One or more static checks could not complete."}
                      </span>
                    </div>
                  </div>
                )}
                <RiskSummary snapshot={snapshot} />

                <section className="finding-controls" aria-label="Finding filters">
                  <label className="finding-search">
                    <span>Search findings</span>
                    <div>
                      <Search aria-hidden="true" />
                      <input
                        value={query}
                        onChange={(event) => setQuery(event.target.value)}
                        placeholder="Title, evidence, tool, or next step"
                      />
                    </div>
                  </label>
                  <label>
                    <span>Category</span>
                    <select
                      value={category}
                      onChange={(event) => setCategory(event.target.value)}
                    >
                      <option value="all">All categories</option>
                      {categories.map((item) => (
                        <option value={item} key={item}>{item}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>Severity</span>
                    <select
                      value={severity}
                      onChange={(event) => setSeverity(event.target.value)}
                    >
                      <option value="all">All severities</option>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </label>
                  <label>
                    <span>Review</span>
                    <select
                      value={disposition}
                      onChange={(event) => setDisposition(event.target.value)}
                    >
                      <option value="all">All decisions</option>
                      {Object.entries(DISPOSITION_LABELS).map(([value, label]) => (
                        <option value={value} key={value}>{label}</option>
                      ))}
                    </select>
                  </label>
                  <strong>{filteredFindings.length} shown</strong>
                </section>

                {!snapshot.findings.length ? (
                  <div className="findings-true-empty">
                    <ShieldCheck aria-hidden="true" />
                    <div>
                      <h3>No configured finding rules matched</h3>
                      <p>
                        The result remains limited to the available evidence and
                        rule version {snapshot.rule_set_version}.
                      </p>
                    </div>
                  </div>
                ) : !filteredFindings.length ? (
                  <div className="findings-true-empty compact">
                    <CircleHelp aria-hidden="true" />
                    <span>No findings match the current filters.</span>
                  </div>
                ) : (
                  <>
                    <div className="finding-list">
                      {filteredFindings.map((finding) => (
                        <FindingRow
                          finding={finding}
                          selected={finding.id === selectedFindingId}
                          onSelect={() => setSelectedFindingId(finding.id)}
                          key={finding.id}
                        />
                      ))}
                    </div>
                    {selectedFinding && (
                      <FindingDetail
                        finding={selectedFinding}
                        caseArchived={selected.case_status === "archived"}
                        saving={saving}
                        onSave={saveReview}
                      />
                    )}
                  </>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
