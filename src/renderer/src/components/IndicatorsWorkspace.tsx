import {
  AlertTriangle,
  ArrowUpRight,
  BadgeCheck,
  CircleHelp,
  FileArchive,
  Fingerprint,
  FolderSearch,
  Link2Off,
  LoaderCircle,
  RadioTower,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Waypoints
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  loadIndicatorWorkspace,
  saveIndicatorReview
} from "../api";
import type {
  IndicatorDisposition,
  IndicatorRecord,
  IndicatorReview,
  IndicatorSample,
  IndicatorValidationStatus,
  IndicatorWorkspace,
  LeadCategory
} from "../types";

interface IndicatorsWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialSampleId: string | null;
  onCreateCase: () => void;
  onOpenCase: (caseId: string) => void;
  onOpenFindings: (sampleId: string) => void;
  onOpenStatic: (sampleId: string) => void;
  onSelectSample: (sampleId: string) => void;
}

const CATEGORY_LABELS: Record<LeadCategory, string> = {
  infrastructure: "Infrastructure",
  developer: "Developer",
  communication: "Communication",
  financial: "Financial",
  campaign: "Campaign"
};

const VALIDATION_LABELS: Record<IndicatorValidationStatus, string> = {
  valid: "Valid format",
  malformed: "Malformed",
  private: "Private network",
  placeholder: "Placeholder",
  third_party_sdk: "Third-party SDK"
};

const DISPOSITION_LABELS: Record<IndicatorDisposition, string> = {
  unreviewed: "Unreviewed",
  relevant: "Relevant to case",
  not_relevant: "Not relevant",
  false_positive: "False positive",
  needs_expert: "Needs expert",
  referred: "Referred"
};

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

function typeLabel(value: string): string {
  if (value === "ip_address") return "IP address";
  if (value === "url") return "URL";
  if (value === "payment_id") return "Payment ID";
  if (value === "cryptocurrency_wallet") return "Cryptocurrency wallet";
  if (value === "network_port") return "Network port";
  return value.charAt(0).toUpperCase() + value.slice(1).replaceAll("_", " ");
}

function reviewForCase(
  indicator: IndicatorRecord,
  caseId: string | null
): IndicatorReview | null {
  return (
    indicator.reviews.find((review) => review.case_id === caseId) ?? null
  );
}

function SampleRail({
  samples,
  selectedSampleId,
  onSelect,
  onShowAll
}: {
  samples: IndicatorSample[];
  selectedSampleId: string | null;
  onSelect: (sample: IndicatorSample) => void;
  onShowAll: () => void;
}) {
  return (
    <aside className="indicator-sample-rail" aria-label="APK indicator scope">
      <div className="indicator-rail-heading">
        <span>Evidence scope</span>
        <strong>{samples.length} APK</strong>
      </div>
      <button
        type="button"
        className={`indicator-sample-option ${
          selectedSampleId === null ? "selected" : ""
        }`}
        onClick={onShowAll}
      >
        <Waypoints aria-hidden="true" />
        <span>
          <strong>All current evidence</strong>
          <small>Find cross-sample matches</small>
        </span>
      </button>
      {samples.map((sample) => (
        <button
          type="button"
          className={`indicator-sample-option ${
            selectedSampleId === sample.sample_id ? "selected" : ""
          }`}
          key={sample.sample_id}
          onClick={() => onSelect(sample)}
        >
          <FileArchive aria-hidden="true" />
          <span>
            <strong>{sample.apk_filename}</strong>
            <small>
              {sample.case_number} · {sample.indicator_count} leads
            </small>
          </span>
        </button>
      ))}
    </aside>
  );
}

function IndicatorDetail({
  indicator,
  preferredCaseId,
  saving,
  onOpenCase,
  onOpenFindings,
  onSave
}: {
  indicator: IndicatorRecord;
  preferredCaseId: string | null;
  saving: boolean;
  onOpenCase: (caseId: string) => void;
  onOpenFindings: (sampleId: string) => void;
  onSave: (
    indicator: IndicatorRecord,
    caseId: string,
    disposition: IndicatorDisposition,
    note: string | null
  ) => Promise<void>;
}) {
  const cases = useMemo(
    () =>
      Array.from(
        new Map(
          indicator.observations.map((observation) => [
            observation.case_id,
            {
              id: observation.case_id,
              number: observation.case_number,
              status: observation.case_status
            }
          ])
        ).values()
      ),
    [indicator]
  );
  const [caseId, setCaseId] = useState(
    preferredCaseId && cases.some((item) => item.id === preferredCaseId)
      ? preferredCaseId
      : cases[0]?.id ?? ""
  );
  const currentReview = reviewForCase(indicator, caseId);
  const [disposition, setDisposition] = useState<IndicatorDisposition>(
    currentReview?.disposition ?? "unreviewed"
  );
  const [note, setNote] = useState(currentReview?.note ?? "");

  useEffect(() => {
    const nextCaseId =
      preferredCaseId && cases.some((item) => item.id === preferredCaseId)
        ? preferredCaseId
        : cases[0]?.id ?? "";
    setCaseId(nextCaseId);
  }, [cases, indicator.id, preferredCaseId]);

  useEffect(() => {
    const review = reviewForCase(indicator, caseId);
    setDisposition(review?.disposition ?? "unreviewed");
    setNote(review?.note ?? "");
  }, [caseId, indicator]);

  const selectedCase = cases.find((item) => item.id === caseId);
  const findings = Array.from(
    new Map(
      indicator.observations
        .flatMap((observation) => observation.related_findings)
        .map((finding) => [finding.id, finding])
    ).values()
  );

  return (
    <section className="indicator-detail" aria-labelledby="indicator-detail-title">
      <header>
        <div>
          <span>{CATEGORY_LABELS[indicator.lead_category]} lead</span>
          <h3 id="indicator-detail-title">{typeLabel(indicator.indicator_type)}</h3>
          <code
            title={
              indicator.sensitive
                ? "Sensitive value redacted"
                : indicator.display_value
            }
          >
            {indicator.display_value}
          </code>
        </div>
        <div className="indicator-detail-badges">
          <span className={`validation-badge ${indicator.validation_status}`}>
            {VALIDATION_LABELS[indicator.validation_status]}
          </span>
          <span className="confidence-badge">
            {indicator.confidence} confidence
          </span>
        </div>
      </header>

      <div className="attribution-guardrail">
        <ShieldAlert aria-hidden="true" />
        <div>
          <strong>Investigative lead, not identity attribution</strong>
          <p>{indicator.attribution_statement}</p>
        </div>
      </div>

      <dl className="indicator-facts">
        <div>
          <dt>Samples</dt>
          <dd>{indicator.sample_count}</dd>
        </div>
        <div>
          <dt>Cases</dt>
          <dd>{indicator.case_count}</dd>
        </div>
        <div>
          <dt>First observed</dt>
          <dd>{DATE_FORMAT.format(new Date(indicator.first_observed_at))}</dd>
        </div>
        <div>
          <dt>Identity records</dt>
          <dd>
            {indicator.external_identity_status === "requires_legal_process"
              ? "Requires Legal Process"
              : "Not applicable"}
          </dd>
        </div>
      </dl>

      {indicator.external_identity_status === "requires_legal_process" && (
        <div className="external-lookup-notice">
          <Link2Off aria-hidden="true" />
          <div>
            <strong>No external lookup performed</strong>
            <span>
              The application has not contacted this value or an enrichment
              provider. Subscriber or owner records require lawful authority.
            </span>
          </div>
        </div>
      )}

      <div className="indicator-subheading">
        <div>
          <h4>Preserved evidence sources</h4>
          <span>{indicator.observations.length} current observations</span>
        </div>
        <Fingerprint aria-hidden="true" />
      </div>
      <div className="indicator-observation-list">
        {indicator.observations.map((observation) => (
          <article key={observation.id}>
            <div className="indicator-source-title">
              <strong>{observation.apk_filename}</strong>
              <button
                type="button"
                className="text-action"
                onClick={() => onOpenCase(observation.case_id)}
              >
                {observation.case_number}
                <ArrowUpRight aria-hidden="true" />
              </button>
            </div>
            <dl>
              <div>
                <dt>Evidence ID</dt>
                <dd><code>{observation.evidence_id}</code></dd>
              </div>
              <div>
                <dt>Source path</dt>
                <dd>
                  {observation.source_paths.join(", ") || "Indexed APK strings"}
                </dd>
              </div>
              <div>
                <dt>Tool</dt>
                <dd>{observation.tool_name} {observation.tool_version}</dd>
              </div>
              <div>
                <dt>Artifact SHA-256</dt>
                <dd>
                  <code title={observation.artifact_sha256}>
                    {observation.artifact_sha256.slice(0, 16)}...
                  </code>
                </dd>
              </div>
            </dl>
          </article>
        ))}
      </div>

      {findings.length > 0 && (
        <>
          <div className="indicator-subheading">
            <div>
              <h4>Related findings</h4>
              <span>Linked by exact evidence ID</span>
            </div>
            <BadgeCheck aria-hidden="true" />
          </div>
          <div className="indicator-related-findings">
            {findings.map((finding) => (
              <button
                type="button"
                key={finding.id}
                onClick={() => onOpenFindings(finding.sample_id)}
              >
                <span className={`severity-badge ${finding.severity}`}>
                  {finding.severity}
                </span>
                <strong>{finding.title}</strong>
                <ArrowUpRight aria-hidden="true" />
              </button>
            ))}
          </div>
        </>
      )}

      <form
        className="indicator-review-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (caseId) {
            void onSave(indicator, caseId, disposition, note || null);
          }
        }}
      >
        <div className="indicator-subheading">
          <div>
            <h4>Officer review</h4>
            <span>Disposition applies only to the selected case</span>
          </div>
          <CircleHelp aria-hidden="true" />
        </div>
        {selectedCase?.status === "archived" && (
          <div className="review-locked">
            <AlertTriangle aria-hidden="true" />
            Archived cases are read-only.
          </div>
        )}
        <div className="review-fields">
          <label>
            <span>Case context</span>
            <select
              value={caseId}
              onChange={(event) => setCaseId(event.target.value)}
            >
              {cases.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.number}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Disposition</span>
            <select
              value={disposition}
              disabled={selectedCase?.status === "archived"}
              onChange={(event) =>
                setDisposition(event.target.value as IndicatorDisposition)
              }
            >
              {Object.entries(DISPOSITION_LABELS).map(([value, label]) => (
                <option key={value} value={value}>{label}</option>
              ))}
            </select>
          </label>
          <label className="indicator-note-field">
            <span>Review note</span>
            <textarea
              value={note}
              maxLength={2000}
              disabled={selectedCase?.status === "archived"}
              placeholder="Record relevance, verification needed, or lawful next step."
              onChange={(event) => setNote(event.target.value)}
            />
          </label>
        </div>
        <div className="review-actions">
          <span>
            {currentReview?.updated_at
              ? `Last saved ${DATE_FORMAT.format(new Date(currentReview.updated_at))}`
              : "Not yet reviewed in this case"}
          </span>
          <button
            className="primary-button"
            type="submit"
            disabled={saving || selectedCase?.status === "archived"}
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

export function IndicatorsWorkspace({
  apiBaseUrl,
  serviceError,
  initialSampleId,
  onCreateCase,
  onOpenCase,
  onOpenFindings,
  onOpenStatic,
  onSelectSample
}: IndicatorsWorkspaceProps) {
  const [workspace, setWorkspace] = useState<IndicatorWorkspace | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(
    initialSampleId
  );
  const [selectedIndicatorId, setSelectedIndicatorId] = useState<string | null>(
    null
  );
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<LeadCategory | "all">("all");
  const [validation, setValidation] = useState<
    IndicatorValidationStatus | "all"
  >("all");
  const [disposition, setDisposition] = useState<
    IndicatorDisposition | "all"
  >("all");

  const reload = useCallback(async () => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    try {
      const data = await loadIndicatorWorkspace(
        apiBaseUrl,
        controller.signal
      );
      setWorkspace(data);
      setSelectedIndicatorId((current) =>
        current && data.indicators.some((item) => item.id === current)
          ? current
          : data.indicators[0]?.id ?? null
      );
    } catch (loadError) {
      setError(
        loadError instanceof Error
          ? loadError.message
          : "Indicators could not be loaded."
      );
    } finally {
      setLoading(false);
    }
    return () => controller.abort();
  }, [apiBaseUrl]);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    setSelectedSampleId(initialSampleId);
  }, [initialSampleId]);

  const selectedSample = workspace?.samples.find(
    (sample) => sample.sample_id === selectedSampleId
  );
  const filteredIndicators = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return (workspace?.indicators ?? []).filter((indicator) => {
      if (
        selectedSampleId &&
        !indicator.observations.some(
          (observation) => observation.sample_id === selectedSampleId
        )
      ) {
        return false;
      }
      if (category !== "all" && indicator.lead_category !== category) {
        return false;
      }
      if (
        validation !== "all" &&
        indicator.validation_status !== validation
      ) {
        return false;
      }
      const contextReview = reviewForCase(
        indicator,
        selectedSample?.case_id ?? null
      );
      const effectiveDisposition = contextReview?.disposition ?? "unreviewed";
      if (
        disposition !== "all" &&
        (selectedSample
          ? effectiveDisposition !== disposition
          : !(
              disposition === "unreviewed"
                ? indicator.reviews.length === 0
                : indicator.reviews.some(
                    (review) => review.disposition === disposition
                  )
            ))
      ) {
        return false;
      }
      return (
        !normalizedQuery ||
        indicator.display_value.toLowerCase().includes(normalizedQuery) ||
        typeLabel(indicator.indicator_type)
          .toLowerCase()
          .includes(normalizedQuery) ||
        indicator.observations.some((observation) =>
          `${observation.case_number} ${observation.apk_filename}`
            .toLowerCase()
            .includes(normalizedQuery)
        )
      );
    });
  }, [
    workspace,
    query,
    category,
    validation,
    disposition,
    selectedSampleId,
    selectedSample
  ]);

  useEffect(() => {
    if (
      !selectedIndicatorId ||
      !filteredIndicators.some((item) => item.id === selectedIndicatorId)
    ) {
      setSelectedIndicatorId(filteredIndicators[0]?.id ?? null);
    }
  }, [filteredIndicators, selectedIndicatorId]);

  const selectedIndicator =
    filteredIndicators.find((item) => item.id === selectedIndicatorId) ?? null;

  const saveReview = async (
    indicator: IndicatorRecord,
    caseId: string,
    nextDisposition: IndicatorDisposition,
    note: string | null
  ) => {
    if (!apiBaseUrl) return;
    setSaving(true);
    setError(null);
    try {
      const review = await saveIndicatorReview(
        apiBaseUrl,
        indicator.id,
        caseId,
        nextDisposition,
        note
      );
      setWorkspace((current) =>
        current
          ? {
              ...current,
              indicators: current.indicators.map((item) =>
                item.id === indicator.id
                  ? {
                      ...item,
                      reviews: [
                        ...item.reviews.filter(
                          (existing) => existing.case_id !== caseId
                        ),
                        review
                      ]
                    }
                  : item
              )
            }
          : current
      );
    } catch (saveError) {
      setError(
        saveError instanceof Error
          ? saveError.message
          : "The indicator review could not be saved."
      );
    } finally {
      setSaving(false);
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
        <span>Normalizing evidence-linked indicators...</span>
      </div>
    );
  }

  if (!workspace?.indicators.length) {
    return (
      <section className="indicators-empty">
        <RadioTower aria-hidden="true" />
        <p className="eyebrow">INDICATORS AND ATTRIBUTION LEADS</p>
        <h1>No extracted indicators</h1>
        <p>
          Complete static analysis on an APK to collect typed technical leads.
          No example or placeholder records are shown.
        </p>
        <div>
          <button className="primary-button" type="button" onClick={onCreateCase}>
            <FolderSearch aria-hidden="true" />
            Create case
          </button>
          <button
            className="secondary-button"
            type="button"
            onClick={() => void reload()}
          >
            <RefreshCw aria-hidden="true" />
            Refresh
          </button>
        </div>
      </section>
    );
  }

  return (
    <section className="indicators-page">
      <header className="page-header indicators-header">
        <div>
          <p className="eyebrow">INDICATORS AND ATTRIBUTION LEADS</p>
          <h1>Technical leads</h1>
          <p>
            Review evidence-linked values and cross-sample matches without
            claiming culprit identity.
          </p>
        </div>
        <button
          className="secondary-button"
          type="button"
          onClick={() => void reload()}
          disabled={loading}
        >
          <RefreshCw className={loading ? "spin" : ""} aria-hidden="true" />
          Refresh evidence
        </button>
      </header>

      {error && (
        <div className="case-error indicators-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="indicators-workspace">
        <SampleRail
          samples={workspace.samples}
          selectedSampleId={selectedSampleId}
          onShowAll={() => setSelectedSampleId(null)}
          onSelect={(sample) => {
            setSelectedSampleId(sample.sample_id);
            onSelectSample(sample.sample_id);
          }}
        />

        <div className="indicators-results">
          <section className="indicator-summary" aria-label="Indicator summary">
            <div>
              <span>Current leads</span>
              <strong>{workspace.summary.indicator_count}</strong>
            </div>
            <div>
              <span>Needs review</span>
              <strong>{workspace.summary.needs_review_count}</strong>
            </div>
            <div>
              <span>Cross-sample matches</span>
              <strong>{workspace.summary.correlated_count}</strong>
            </div>
            <div>
              <span>Context flags</span>
              <strong>{workspace.summary.flagged_count}</strong>
            </div>
          </section>

          {selectedSample && (
            <div className="indicator-scope-bar">
              <div>
                <strong>{selectedSample.apk_filename}</strong>
                <span>{selectedSample.case_number} · {selectedSample.case_title}</span>
              </div>
              <div>
                <button
                  className="text-action"
                  type="button"
                  onClick={() => onOpenStatic(selectedSample.sample_id)}
                >
                  Static evidence
                  <ArrowUpRight aria-hidden="true" />
                </button>
                <button
                  className="text-action"
                  type="button"
                  onClick={() => onOpenCase(selectedSample.case_id)}
                >
                  Open case
                  <ArrowUpRight aria-hidden="true" />
                </button>
              </div>
            </div>
          )}

          <div className="indicator-controls">
            <label className="indicator-search">
              <Search aria-hidden="true" />
              <span className="sr-only">Search indicators</span>
              <input
                value={query}
                placeholder="Search value, type, case, or APK"
                onChange={(event) => setQuery(event.target.value)}
              />
            </label>
            <label>
              <span className="sr-only">Lead category</span>
              <select
                value={category}
                onChange={(event) =>
                  setCategory(event.target.value as LeadCategory | "all")
                }
              >
                <option value="all">All lead categories</option>
                {Object.entries(CATEGORY_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </label>
            <label>
              <span className="sr-only">Validation status</span>
              <select
                value={validation}
                onChange={(event) =>
                  setValidation(
                    event.target.value as IndicatorValidationStatus | "all"
                  )
                }
              >
                <option value="all">All context flags</option>
                {Object.entries(VALIDATION_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </label>
            <label>
              <span className="sr-only">Review state filter</span>
              <select
                value={disposition}
                onChange={(event) =>
                  setDisposition(
                    event.target.value as IndicatorDisposition | "all"
                  )
                }
              >
                <option value="all">All review states</option>
                {Object.entries(DISPOSITION_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </label>
            <strong>{filteredIndicators.length} shown</strong>
          </div>

          <div className="indicator-review-workspace">
            <div className="indicator-list" aria-label="Technical leads">
              {filteredIndicators.length ? (
                filteredIndicators.map((indicator) => {
                  const contextReview = reviewForCase(
                    indicator,
                    selectedSample?.case_id ?? null
                  );
                  return (
                    <button
                      type="button"
                      className={`indicator-row ${
                        indicator.id === selectedIndicatorId ? "selected" : ""
                      }`}
                      key={indicator.id}
                      onClick={() => setSelectedIndicatorId(indicator.id)}
                    >
                      <span className={`indicator-kind ${indicator.lead_category}`}>
                        <RadioTower aria-hidden="true" />
                      </span>
                      <span className="indicator-row-value">
                        <small>{typeLabel(indicator.indicator_type)}</small>
                        <code>{indicator.display_value}</code>
                        <span>
                          {indicator.sample_count} sample
                          {indicator.sample_count === 1 ? "" : "s"}
                        </span>
                      </span>
                      <span className="indicator-row-state">
                        <span className={`validation-badge ${indicator.validation_status}`}>
                          {VALIDATION_LABELS[indicator.validation_status]}
                        </span>
                        <small>
                          {DISPOSITION_LABELS[
                            contextReview?.disposition ?? "unreviewed"
                          ]}
                        </small>
                      </span>
                    </button>
                  );
                })
              ) : (
                <div className="indicator-filter-empty">
                  <Search aria-hidden="true" />
                  <strong>No leads match these filters</strong>
                  <span>Adjust the scope or filter values.</span>
                </div>
              )}
            </div>

            {selectedIndicator ? (
              <IndicatorDetail
                indicator={selectedIndicator}
                preferredCaseId={selectedSample?.case_id ?? null}
                saving={saving}
                onOpenCase={onOpenCase}
                onOpenFindings={onOpenFindings}
                onSave={saveReview}
              />
            ) : (
              <div className="indicator-detail-empty">
                <RadioTower aria-hidden="true" />
                <span>Select a technical lead to inspect its evidence.</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
