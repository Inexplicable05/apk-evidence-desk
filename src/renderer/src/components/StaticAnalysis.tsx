import {
  AlertTriangle,
  Ban,
  Binary,
  Boxes,
  Braces,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Code2,
  Database,
  FileArchive,
  FileCode2,
  KeyRound,
  Library,
  LoaderCircle,
  LockKeyhole,
  Play,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Square,
  Wrench,
  Workflow
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  cancelStaticAnalysis,
  getStaticJob,
  loadStaticSamples,
  retryStaticAnalysis,
  startStaticAnalysis
} from "../api";
import type {
  AdvancedAdapter,
  AdvancedCodeFinding,
  AdvancedIndicator,
  StaticCertificate,
  StaticComponent,
  StaticJob,
  StaticPermission,
  StaticResult,
  StaticSample
} from "../types";
import { CaseStatusLabel } from "./CaseStatus";

type ResultTab =
  | "overview"
  | "permissions"
  | "components"
  | "code"
  | "leads"
  | "libraries"
  | "signature";

interface StaticAnalysisProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialSampleId: string | null;
  onCreateCase: () => void;
  onOpenCase: (caseId: string) => void;
  onSelectSample: (sampleId: string) => void;
}

const terminalStatuses = new Set([
  "partial",
  "completed",
  "failed",
  "cancelled"
]);

function formatBytes(bytes: number | null): string {
  if (bytes === null) {
    return "Size unavailable";
  }
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function displayValue(value: string | null): string {
  return value || "Not declared";
}

function booleanValue(value: boolean | null): string {
  if (value === null) {
    return "Not declared";
  }
  return value ? "Yes" : "No";
}

function ClaimBadge({
  label
}: {
  label: "Found in APK" | "Found in code" | "Requested by APK";
}) {
  return <span className="claim-badge">{label}</span>;
}

function OverviewPanel({ result }: { result: StaticResult }) {
  const identity = result.identity;
  const configuration = result.configuration;
  return (
    <div className="static-panel">
      <section className="identity-grid" aria-label="App identification">
        <div>
          <span>App name</span>
          <strong>{displayValue(identity.app_name)}</strong>
        </div>
        <div>
          <span>Package</span>
          <strong>{identity.package_name}</strong>
        </div>
        <div>
          <span>Version</span>
          <strong>
            {displayValue(identity.version_name)} ({displayValue(identity.version_code)})
          </strong>
        </div>
        <div>
          <span>Android SDK</span>
          <strong>
            Minimum {displayValue(identity.minimum_sdk)}, target{" "}
            {displayValue(identity.target_sdk)}
          </strong>
        </div>
        <div>
          <span>Main activity</span>
          <strong>{displayValue(identity.main_activity)}</strong>
        </div>
        <div>
          <span>CPU architectures</span>
          <strong>
            {identity.architectures.length
              ? identity.architectures.join(", ")
              : "No native architecture declared"}
          </strong>
        </div>
      </section>

      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>App behavior setup</h3>
            <span>Manifest declarations</span>
          </div>
          <ClaimBadge label="Found in APK" />
        </div>
        <div className="configuration-grid">
          <div>
            <span>Debug mode</span>
            <strong>{booleanValue(configuration.debuggable)}</strong>
          </div>
          <div>
            <span>Application backup</span>
            <strong>{booleanValue(configuration.allow_backup)}</strong>
          </div>
          <div>
            <span>Cleartext traffic</span>
            <strong>{booleanValue(configuration.uses_cleartext_traffic)}</strong>
          </div>
          <div>
            <span>Network security config</span>
            <strong>
              {displayValue(configuration.network_security_config)}
            </strong>
          </div>
        </div>
        {result.behaviors.length ? (
          <div className="behavior-list">
            {result.behaviors.map((behavior) => (
              <div key={behavior.id}>
                <ShieldAlert aria-hidden="true" />
                <div>
                  <strong>{behavior.label}</strong>
                  <code>{behavior.evidence.join(", ")}</code>
                </div>
                <ClaimBadge label={behavior.claim_label} />
              </div>
            ))}
          </div>
        ) : (
          <div className="static-true-empty">
            <ShieldCheck aria-hidden="true" />
            <span>No special access-service declarations were found.</span>
          </div>
        )}
      </section>
    </div>
  );
}

function PermissionsPanel({
  permissions
}: {
  permissions: StaticPermission[];
}) {
  const ordered = [...permissions].sort((left, right) => {
    const order = { high: 0, medium: 1, standard: 2 };
    return order[left.risk] - order[right.risk] ||
      left.short_name.localeCompare(right.short_name);
  });
  if (!ordered.length) {
    return (
      <div className="static-true-empty large">
        <ShieldCheck aria-hidden="true" />
        <div>
          <strong>No permissions declared</strong>
          <span>The manifest did not request Android permissions.</span>
        </div>
      </div>
    );
  }
  return (
    <div className="permission-list">
      <div className="evidence-caveat">
        Requested access describes capability. It does not prove the access was
        granted or used.
      </div>
      {ordered.map((permission) => (
        <div className="permission-row" key={permission.name}>
          <ShieldAlert aria-hidden="true" />
          <div>
            <strong>{permission.short_name}</strong>
            <span>
              {permission.group}; {permission.explanation}
            </span>
            <code>{permission.name}</code>
          </div>
          <div>
            <span className={`risk-label ${permission.risk}`}>
              {permission.risk}
            </span>
            <ClaimBadge label="Requested by APK" />
          </div>
        </div>
      ))}
    </div>
  );
}

function exportedLabel(component: StaticComponent): string {
  if (component.exported === null) {
    return "Not declared";
  }
  if (
    component.exported &&
    component.exported_basis === "inferred_from_intent_filter"
  ) {
    return "Likely exported";
  }
  return component.exported ? "Exported" : "Not exported";
}

function ComponentsPanel({
  components
}: {
  components: StaticComponent[];
}) {
  if (!components.length) {
    return (
      <div className="static-true-empty large">
        <Workflow aria-hidden="true" />
        <span>No Android components could be extracted.</span>
      </div>
    );
  }
  return (
    <div className="component-table-wrap">
      <table className="component-table">
        <thead>
          <tr>
            <th>Type</th>
            <th>Component</th>
            <th>External access</th>
            <th>Intent filters</th>
            <th>Deep links</th>
          </tr>
        </thead>
        <tbody>
          {components.map((component) => (
            <tr key={`${component.kind}-${component.name}`}>
              <td>{component.kind}</td>
              <td>
                <code title={component.name}>{component.name}</code>
              </td>
              <td>{exportedLabel(component)}</td>
              <td>{component.intent_filters.length}</td>
              <td>{component.deep_links.length}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CertificateRecord({
  certificate
}: {
  certificate: StaticCertificate;
}) {
  return (
    <section className="certificate-record">
      <div className="static-section-title">
        <div>
          <h3>Signing certificate</h3>
          <span>
            {certificate.debug_certificate
              ? "Debug certificate detected"
              : certificate.signature_algorithm}
          </span>
        </div>
        <ClaimBadge label="Found in APK" />
      </div>
      <dl>
        <div>
          <dt>Subject</dt>
          <dd>{certificate.subject}</dd>
        </div>
        <div>
          <dt>Issuer</dt>
          <dd>{certificate.issuer}</dd>
        </div>
        <div>
          <dt>Certificate SHA-256</dt>
          <dd>
            <code>{certificate.sha256}</code>
          </dd>
        </div>
        <div>
          <dt>Serial number</dt>
          <dd>{certificate.serial_number}</dd>
        </div>
        <div>
          <dt>Valid from</dt>
          <dd>{new Date(certificate.valid_from).toLocaleString()}</dd>
        </div>
        <div>
          <dt>Valid until</dt>
          <dd>{new Date(certificate.valid_until).toLocaleString()}</dd>
        </div>
      </dl>
    </section>
  );
}

function SignaturePanel({ result }: { result: StaticResult }) {
  const signature = result.signature;
  return (
    <div className="static-panel">
      <section
        className={`signature-verification ${signature.integrity_verification.status}`}
      >
        {signature.integrity_verification.status === "verified" ? (
          <CheckCircle2 aria-hidden="true" />
        ) : (
          <AlertTriangle aria-hidden="true" />
        )}
        <div>
          <strong>
            {signature.integrity_verification.status === "verified"
              ? "Signature integrity verified"
              : "Signature verification is partial"}
          </strong>
          <p>{signature.integrity_verification.detail}</p>
        </div>
      </section>
      <section className="scheme-strip" aria-label="Signing schemes detected">
        {Object.entries(signature.detected_schemes).map(([scheme, found]) => (
          <div key={scheme}>
            <span>{scheme.toUpperCase()}</span>
            <strong>
              {found === null ? "Not checked" : found ? "Detected" : "Not detected"}
            </strong>
          </div>
        ))}
      </section>
      {signature.certificates.length ? (
        signature.certificates.map((certificate) => (
          <CertificateRecord
            certificate={certificate}
            key={certificate.sha256}
          />
        ))
      ) : (
        <div className="static-true-empty large">
          <KeyRound aria-hidden="true" />
          <span>No signing certificate was extracted.</span>
        </div>
      )}
    </div>
  );
}

function ReviewBadge() {
  return <span className="review-badge">Needs Expert Review</span>;
}

function CodeAndFilesPanel({ result }: { result: StaticResult }) {
  const advanced = result.advanced;
  const code = advanced.code_index;
  return (
    <div className="static-panel advanced-panel">
      <section className="advanced-summary-grid" aria-label="Advanced code index">
        <div>
          <FileArchive aria-hidden="true" />
          <span>Archive entries</span>
          <strong>{advanced.inventory.entry_count.toLocaleString()}</strong>
        </div>
        <div>
          <Braces aria-hidden="true" />
          <span>Indexed strings</span>
          <strong>{code.indexed_strings.toLocaleString()}</strong>
        </div>
        <div>
          <Code2 aria-hidden="true" />
          <span>Method references</span>
          <strong>{code.method_references.toLocaleString()}</strong>
        </div>
        <div>
          <Binary aria-hidden="true" />
          <span>Classes</span>
          <strong>{code.class_names.toLocaleString()}</strong>
        </div>
      </section>

      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Embedded content</h3>
            <span>Files recorded without launching or executing them</span>
          </div>
          <ClaimBadge label="Found in APK" />
        </div>
        <div className="file-category-list">
          {advanced.inventory.categories.map((category) => (
            <div key={category.name}>
              <span>{category.name}</span>
              <strong>{category.count}</strong>
            </div>
          ))}
        </div>
        {advanced.inventory.notable_files.length ? (
          <div className="advanced-table-wrap">
            <table className="advanced-table">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Type</th>
                  <th>Size</th>
                  <th>Review flag</th>
                </tr>
              </thead>
              <tbody>
                {advanced.inventory.notable_files.map((file) => (
                  <tr key={`${file.path}-${file.compressed_size}`}>
                    <td><code title={file.path}>{file.path}</code></td>
                    <td>{file.category}</td>
                    <td>{formatBytes(file.size)}</td>
                    <td>{file.flags.join(", ") || "None"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="static-true-empty">
            <FileCode2 aria-hidden="true" />
            <span>No notable embedded files were identified.</span>
          </div>
        )}
      </section>

      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Integrity and repackaging checks</h3>
            <span>Archive-level observations and comparison limits</span>
          </div>
        </div>
        <div className="integrity-check-list">
          {advanced.integrity_checks.map((check) => (
            <div key={check.id}>
              {check.status === "not_found" ? (
                <CheckCircle2 aria-hidden="true" />
              ) : check.status === "found" ? (
                <AlertTriangle aria-hidden="true" />
              ) : (
                <CircleHelp aria-hidden="true" />
              )}
              <div>
                <strong>{check.title}</strong>
                <span>{check.detail}</span>
              </div>
              <span className={`check-status ${check.status}`}>
                {check.status === "not_found"
                  ? "Not found"
                  : check.status === "found"
                    ? "Review"
                    : "Not determined"}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

function CodeFinding({ finding }: { finding: AdvancedCodeFinding }) {
  return (
    <article className="advanced-lead">
      <div className="lead-icon">
        <ScanSearch aria-hidden="true" />
      </div>
      <div>
        <div className="lead-heading">
          <strong>{finding.title}</strong>
          <span className={`risk-label ${finding.severity}`}>
            {finding.severity}
          </span>
        </div>
        <p>{finding.summary}</p>
        <div className="lead-evidence">
          {finding.evidence.map((evidence, index) => (
            <code key={`${evidence.source}-${index}`} title={evidence.value}>
              {evidence.value}
            </code>
          ))}
        </div>
        <small>
          Confidence: {finding.confidence}; source{" "}
          {finding.sources.join(", ")}
        </small>
      </div>
      <ReviewBadge />
    </article>
  );
}

function IndicatorRow({ indicator }: { indicator: AdvancedIndicator }) {
  return (
    <tr>
      <td>{indicator.secret_kind || indicator.type}</td>
      <td>
        <code title={indicator.sensitive ? "Sensitive value redacted" : indicator.value}>
          {indicator.value}
        </code>
        {indicator.sensitive && (
          <span className="redacted-label">
            <LockKeyhole aria-hidden="true" />
            Redacted
          </span>
        )}
      </td>
      <td>{indicator.sources.join(", ")}</td>
      <td>{indicator.occurrences}</td>
      <td><ReviewBadge /></td>
    </tr>
  );
}

function ReviewLeadsPanel({ result }: { result: StaticResult }) {
  const advanced = result.advanced;
  return (
    <div className="static-panel advanced-panel">
      <div className="evidence-caveat strong">
        Static clues show possible capability. They do not prove the app used
        that capability on a phone.
      </div>
      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Risky code clues</h3>
            <span>Rule matches retained with source context</span>
          </div>
          <strong className="section-count">{advanced.findings.length}</strong>
        </div>
        {advanced.findings.length ? (
          <div className="advanced-lead-list">
            {advanced.findings.map((finding) => (
              <CodeFinding finding={finding} key={finding.id} />
            ))}
          </div>
        ) : (
          <div className="static-true-empty">
            <ShieldCheck aria-hidden="true" />
            <span>No built-in risky code rules matched.</span>
          </div>
        )}
      </section>
      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Extracted indicators</h3>
            <span>Displayed as inert text; sensitive values are redacted</span>
          </div>
          <strong className="section-count">{advanced.indicators.length}</strong>
        </div>
        {advanced.indicators.length ? (
          <div className="advanced-table-wrap">
            <table className="advanced-table indicator-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Source</th>
                  <th>Count</th>
                  <th>Review</th>
                </tr>
              </thead>
              <tbody>
                {advanced.indicators.map((indicator) => (
                  <IndicatorRow
                    indicator={indicator}
                    key={`${indicator.type}-${indicator.value}`}
                  />
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="static-true-empty">
            <Database aria-hidden="true" />
            <span>No network, account, payment, wallet, or secret indicators were extracted.</span>
          </div>
        )}
      </section>
    </div>
  );
}

function AdapterStatus({ adapter }: { adapter: AdvancedAdapter }) {
  return (
    <div className="adapter-row">
      <Wrench aria-hidden="true" />
      <div>
        <strong>{adapter.name}</strong>
        <span>{adapter.detail}</span>
      </div>
      <div>
        <span className={`adapter-status ${adapter.status}`}>
          {adapter.status.replace("_", " ")}
        </span>
        {(adapter.adapter_version || adapter.engine_version) && (
          <code>
            {adapter.adapter_version && `adapter ${adapter.adapter_version}`}
            {adapter.adapter_version && adapter.engine_version && " / "}
            {adapter.engine_version && `engine ${adapter.engine_version}`}
          </code>
        )}
      </div>
    </div>
  );
}

function LibrariesPanel({ result }: { result: StaticResult }) {
  const advanced = result.advanced;
  return (
    <div className="static-panel advanced-panel">
      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Third-party libraries and SDKs</h3>
            <span>Package-signature matches separated from app-owned code</span>
          </div>
          <ClaimBadge label="Found in code" />
        </div>
        <div className="ownership-strip">
          <div>
            <span>App-owned classes</span>
            <strong>{advanced.code_index.app_owned_classes}</strong>
          </div>
          <div>
            <span>Other classes</span>
            <strong>{advanced.code_index.other_classes}</strong>
          </div>
        </div>
        {advanced.sdks.length ? (
          <div className="sdk-list">
            {advanced.sdks.map((sdk) => (
              <div key={sdk.id}>
                <Library aria-hidden="true" />
                <div>
                  <strong>{sdk.name}</strong>
                  <span>{sdk.category}; {sdk.class_count} matching classes</span>
                  <code>{sdk.package_prefix}</code>
                </div>
                <ReviewBadge />
              </div>
            ))}
          </div>
        ) : (
          <div className="static-true-empty">
            <Boxes aria-hidden="true" />
            <span>No configured SDK signatures matched.</span>
          </div>
        )}
      </section>

      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Packing and obfuscation clues</h3>
            <span>Heuristics that can reduce static-analysis coverage</span>
          </div>
        </div>
        {advanced.protections.length ? (
          <div className="protection-list">
            {advanced.protections.map((protection) => (
              <div key={protection.id}>
                <ShieldAlert aria-hidden="true" />
                <div>
                  <strong>{protection.title}</strong>
                  <span>{protection.detail}</span>
                </div>
                <ReviewBadge />
              </div>
            ))}
          </div>
        ) : (
          <div className="static-true-empty">
            <ShieldCheck aria-hidden="true" />
            <span>No built-in packing or obfuscation heuristic matched.</span>
          </div>
        )}
      </section>

      <section className="static-result-section">
        <div className="static-section-title">
          <div>
            <h3>Analysis tool coverage</h3>
            <span>Optional tools never block the built-in local examination</span>
          </div>
        </div>
        <div className="adapter-list">
          {advanced.adapters.map((adapter) => (
            <AdapterStatus adapter={adapter} key={adapter.id} />
          ))}
        </div>
      </section>
    </div>
  );
}

function ResultView({
  job,
  activeTab,
  onTab
}: {
  job: StaticJob;
  activeTab: ResultTab;
  onTab: (tab: ResultTab) => void;
}) {
  const result = job.result;
  if (!result) {
    return null;
  }
  const tabs: { id: ResultTab; label: string; count?: number }[] = [
    { id: "overview", label: "Overview" },
    {
      id: "permissions",
      label: "Phone access",
      count: result.permissions.length
    },
    {
      id: "components",
      label: "App setup",
      count: result.components.length
    },
    {
      id: "code",
      label: "Code & files",
      count: result.advanced.inventory.entry_count
    },
    {
      id: "leads",
      label: "Review leads",
      count: result.advanced.findings.length + result.advanced.indicators.length
    },
    {
      id: "libraries",
      label: "Libraries & tools",
      count: result.advanced.sdks.length + result.advanced.protections.length
    },
    {
      id: "signature",
      label: "Developer signature",
      count: result.signature.certificates.length
    }
  ];
  return (
    <>
      <div className="result-tabs" role="tablist" aria-label="Static results">
        {tabs.map((tab) => (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            className={activeTab === tab.id ? "active" : ""}
            onClick={() => onTab(tab.id)}
            key={tab.id}
          >
            {tab.label}
            {tab.count !== undefined && <span>{tab.count}</span>}
          </button>
        ))}
      </div>
      {activeTab === "overview" && <OverviewPanel result={result} />}
      {activeTab === "permissions" && (
        <PermissionsPanel permissions={result.permissions} />
      )}
      {activeTab === "components" && (
        <ComponentsPanel components={result.components} />
      )}
      {activeTab === "code" && <CodeAndFilesPanel result={result} />}
      {activeTab === "leads" && <ReviewLeadsPanel result={result} />}
      {activeTab === "libraries" && <LibrariesPanel result={result} />}
      {activeTab === "signature" && <SignaturePanel result={result} />}
    </>
  );
}

export function StaticAnalysis({
  apiBaseUrl,
  serviceError,
  initialSampleId,
  onCreateCase,
  onOpenCase,
  onSelectSample
}: StaticAnalysisProps) {
  const [samples, setSamples] = useState<StaticSample[]>([]);
  const [selectedId, setSelectedId] = useState(initialSampleId);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ResultTab>("overview");

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!apiBaseUrl) {
        setLoading(false);
        return;
      }
      try {
        const response = await loadStaticSamples(apiBaseUrl, signal);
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
        if (!(loadError instanceof DOMException && loadError.name === "AbortError")) {
          setError(
            loadError instanceof Error
              ? loadError.message
              : "Static-analysis samples could not be loaded."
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
  const job = selected?.latest_job ?? null;
  const busy = Boolean(job && !terminalStatuses.has(job.status));

  useEffect(() => {
    if (!apiBaseUrl || !job || terminalStatuses.has(job.status)) {
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const nextJob = await getStaticJob(apiBaseUrl, job.id);
        setSamples((current) =>
          current.map((sample) =>
            sample.sample_id === nextJob.sample_id
              ? { ...sample, latest_job: nextJob }
              : sample
          )
        );
      } catch (pollError) {
        setError(
          pollError instanceof Error
            ? pollError.message
            : "Static-analysis progress could not be refreshed."
        );
      }
    }, 500);
    return () => window.clearTimeout(timer);
  }, [apiBaseUrl, job]);

  async function begin() {
    if (!apiBaseUrl || !selected) {
      return;
    }
    setError(null);
    try {
      const nextJob =
        job && terminalStatuses.has(job.status)
          ? await retryStaticAnalysis(apiBaseUrl, job.id)
          : await startStaticAnalysis(apiBaseUrl, selected.sample_id);
      setSamples((current) =>
        current.map((sample) =>
          sample.sample_id === selected.sample_id
            ? { ...sample, latest_job: nextJob }
            : sample
        )
      );
    } catch (startError) {
      setError(
        startError instanceof Error
          ? startError.message
          : "Static analysis could not start."
      );
    }
  }

  async function cancel() {
    if (!apiBaseUrl || !job) {
      return;
    }
    try {
      const nextJob = await cancelStaticAnalysis(apiBaseUrl, job.id);
      setSamples((current) =>
        current.map((sample) =>
          sample.sample_id === nextJob.sample_id
            ? { ...sample, latest_job: nextJob }
            : sample
        )
      );
    } catch (cancelError) {
      setError(
        cancelError instanceof Error
          ? cancelError.message
          : "Static analysis could not be cancelled."
      );
    }
  }

  if (loading) {
    return (
      <div className="workspace-loading">
        <LoaderCircle className="spin" />
        <span>Loading preserved APK samples...</span>
      </div>
    );
  }

  if (!samples.length) {
    return (
      <section className="static-empty">
        <FileArchive aria-hidden="true" />
        <p className="eyebrow">Static analysis</p>
        <h1>No APK evidence available</h1>
        <p>Create a case and preserve an APK before starting static analysis.</p>
        <button className="primary-button" type="button" onClick={onCreateCase}>
          <FileArchive aria-hidden="true" />
          New case
        </button>
      </section>
    );
  }

  return (
    <section className="static-page">
      <header className="page-header static-header">
        <div>
          <p className="eyebrow">Evidence examination</p>
          <h1>Static analysis</h1>
          <p>
            Identity, requested access, code clues, embedded indicators, and
            developer signature.
          </p>
        </div>
        <div className="workspace-header-actions">
          <button
            className="secondary-button"
            type="button"
            onClick={() => void load()}
            disabled={busy}
          >
            <RefreshCw aria-hidden="true" />
            Refresh
          </button>
          {busy ? (
            <button className="secondary-button" type="button" onClick={cancel}>
              <Square aria-hidden="true" />
              Cancel analysis
            </button>
          ) : (
            <button className="primary-button" type="button" onClick={begin}>
              {job ? <RotateCcw aria-hidden="true" /> : <Play aria-hidden="true" />}
              {job ? "Run again" : "Start analysis"}
            </button>
          )}
        </div>
      </header>

      {(error || serviceError) && (
        <div className="case-error static-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error || serviceError}</span>
        </div>
      )}

      <div className="static-workspace">
        <aside className="sample-browser" aria-label="APK samples">
          <div className="sample-browser-heading">
            <span>Preserved APKs</span>
            <strong>{samples.length}</strong>
          </div>
          <div>
            {samples.map((sample) => (
              <button
                type="button"
                className={
                  sample.sample_id === selected?.sample_id ? "active" : ""
                }
                onClick={() => {
                  setSelectedId(sample.sample_id);
                  setActiveTab("overview");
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
          <div className="static-results">
            <div className="selected-sample-heading">
              <div>
                <span>{selected.case_number}</span>
                <h2>{selected.apk_filename}</h2>
                <code title={selected.sha256}>{selected.sha256}</code>
              </div>
              <div>
                <CaseStatusLabel
                  value={
                    job?.status === "cancelled"
                      ? selected.static_status
                      : job?.status ?? selected.static_status
                  }
                />
                <button
                  className="table-icon-button"
                  type="button"
                  title="Open case"
                  aria-label={`Open case ${selected.case_number}`}
                  onClick={() => onOpenCase(selected.case_id)}
                >
                  <Smartphone aria-hidden="true" />
                </button>
              </div>
            </div>

            {busy && job && (
              <div className="static-job-progress" aria-live="polite">
                <LoaderCircle className="spin" aria-hidden="true" />
                <div>
                  <strong>{job.message}</strong>
                  <progress max="100" value={job.progress} />
                </div>
                <span>{job.progress}%</span>
              </div>
            )}

            {job?.status === "partial" && (
              <div className="static-partial" role="status">
                <AlertTriangle aria-hidden="true" />
                <div>
                  <strong>Analysis completed with a limitation</strong>
                  <p>{job.partial_reason}</p>
                </div>
              </div>
            )}

            {job?.status === "failed" && (
              <div className="static-failed" role="alert">
                <Ban aria-hidden="true" />
                <div>
                  <strong>Static analysis could not complete</strong>
                  <p>{job.message}</p>
                </div>
              </div>
            )}

            {!job && (
              <div className="static-awaiting">
                <ShieldCheck aria-hidden="true" />
                <h3>Ready for non-executing examination</h3>
                <p>No static result has been recorded for this APK.</p>
              </div>
            )}

            {job?.result && (
              <ResultView
                job={job}
                activeTab={activeTab}
                onTab={setActiveTab}
              />
            )}
          </div>
        )}
      </div>
    </section>
  );
}
