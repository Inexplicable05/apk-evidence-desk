import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  Eye,
  FileCheck2,
  FolderOpen,
  Gauge,
  Hash,
  LoaderCircle,
  LockKeyhole,
  MonitorPlay,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Square,
  UserRoundCheck,
  Workflow
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  cancelDynamicRun,
  loadDynamicWorkspace,
  startDynamicRun
} from "../api";
import type {
  DynamicArtifact,
  DynamicRun,
  DynamicSample,
  DynamicWorkspace
} from "../types";

interface DynamicRunsWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialSampleId: string | null;
  onOpenReadiness: () => void;
  onOpenGuided: () => void;
  onSelectSample: (sampleId: string) => void;
}

const ACTIVE_STATUSES = new Set([
  "queued",
  "preparing",
  "running",
  "collecting"
]);

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

function label(value: string): string {
  return value.replaceAll("_", " ");
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 ** 2).toFixed(1)} MB`;
}

function detailText(detail: Record<string, unknown>): string {
  const values = Object.entries(detail).map(([key, value]) => {
    const rendered =
      typeof value === "string" ? value : JSON.stringify(value);
    return `${label(key)}: ${rendered}`;
  });
  return values.join(" | ") || "No additional detail";
}

function ArtifactActions({ artifact }: { artifact: DynamicArtifact }) {
  return (
    <div className="dynamic-artifact-actions">
      <button
        className="table-icon-button"
        type="button"
        aria-label={`Open ${artifact.filename}`}
        title="Open preserved artifact"
        onClick={() => void window.apkAnalysis.openReportFile(artifact.local_path)}
      >
        <Eye aria-hidden="true" />
      </button>
      <button
        className="table-icon-button"
        type="button"
        aria-label={`Show ${artifact.filename} in folder`}
        title="Show in evidence folder"
        onClick={() => void window.apkAnalysis.showReportFile(artifact.local_path)}
      >
        <FolderOpen aria-hidden="true" />
      </button>
    </div>
  );
}

export function DynamicRunsWorkspace({
  apiBaseUrl,
  serviceError,
  initialSampleId,
  onOpenReadiness,
  onOpenGuided,
  onSelectSample
}: DynamicRunsWorkspaceProps) {
  const [workspace, setWorkspace] = useState<DynamicWorkspace | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(initialSampleId);
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    try {
      const loaded = await loadDynamicWorkspace(apiBaseUrl, signal);
      setWorkspace(loaded);
      setSelectedId((current) => {
        if (
          current &&
          loaded.samples.some((sample) => sample.sample_id === current)
        ) {
          return current;
        }
        return loaded.samples[0]?.sample_id ?? null;
      });
      setError(null);
    } catch (loadError) {
      if (loadError instanceof DOMException && loadError.name === "AbortError") {
        return;
      }
      setError(
        loadError instanceof Error
          ? loadError.message
          : "Automated dynamic runs could not be loaded."
      );
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    void refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

  const active = Boolean(workspace?.summary.active_count);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => void refresh(), 750);
    return () => window.clearInterval(timer);
  }, [active, refresh]);

  const selected = useMemo(
    () =>
      workspace?.samples.find((sample) => sample.sample_id === selectedId) ??
      null,
    [selectedId, workspace]
  );
  const latestRun = selected?.runs[0] ?? null;
  const activeRun =
    selected?.runs.find((run) => ACTIVE_STATUSES.has(run.status)) ?? null;
  const staticReady =
    selected?.static_status === "completed" ||
    selected?.static_status === "partial";
  const canStart = Boolean(
    apiBaseUrl &&
      selected &&
      staticReady &&
      workspace?.installation_enabled &&
      !activeRun &&
      !starting
  );

  const selectSample = (sample: DynamicSample) => {
    setSelectedId(sample.sample_id);
    onSelectSample(sample.sample_id);
  };

  const startRun = async () => {
    if (!apiBaseUrl || !selected || !canStart) return;
    setStarting(true);
    setError(null);
    try {
      await startDynamicRun(apiBaseUrl, selected.sample_id);
      await refresh();
    } catch (runError) {
      setError(
        runError instanceof Error
          ? runError.message
          : "The automated run could not be started."
      );
    } finally {
      setStarting(false);
    }
  };

  const stopRun = async (run: DynamicRun) => {
    if (!apiBaseUrl) return;
    setCancelling(true);
    setError(null);
    try {
      await cancelDynamicRun(apiBaseUrl, run.id);
      await refresh();
    } catch (cancelError) {
      setError(
        cancelError instanceof Error
          ? cancelError.message
          : "The dynamic run could not be cancelled."
      );
    } finally {
      setCancelling(false);
    }
  };

  return (
    <div className="sandbox-page dynamic-page">
      <div className="sandbox-mode-tabs" role="tablist" aria-label="Sandbox mode">
        <button type="button" role="tab" aria-selected="false" onClick={onOpenReadiness}>
          <ShieldCheck aria-hidden="true" />
          Readiness
        </button>
        <button type="button" role="tab" aria-selected="true">
          <MonitorPlay aria-hidden="true" />
          Automated runs
        </button>
        <button type="button" role="tab" aria-selected="false" onClick={onOpenGuided}>
          <UserRoundCheck aria-hidden="true" />
          Guided session
        </button>
      </div>

      <header className="page-header sandbox-header">
        <div>
          <p className="eyebrow">AUTOMATED DYNAMIC ANALYSIS</p>
          <h1>Automated dynamic runs</h1>
          <p className="page-summary">Bounded runtime observation and evidence preservation</p>
        </div>
        <button
          className="secondary-button"
          type="button"
          disabled={!apiBaseUrl || loading}
          onClick={() => void refresh()}
        >
          <RefreshCw className={loading ? "spin" : ""} aria-hidden="true" />
          Refresh
        </button>
      </header>

      {(serviceError || error) && (
        <section className="sandbox-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error ?? serviceError}</span>
        </section>
      )}

      <section
        className={`dynamic-gate ${workspace?.installation_enabled ? "ready" : "blocked"}`}
      >
        {workspace?.installation_enabled ? (
          <ShieldCheck aria-hidden="true" />
        ) : (
          <LockKeyhole aria-hidden="true" />
        )}
        <div>
          <span>Phase 9 safety gate</span>
          <h2>
            {workspace?.installation_enabled
              ? "Execution available"
              : "Execution blocked"}
          </h2>
          <p>
            {workspace?.installation_enabled
              ? "A fresh readiness check will run again before every APK execution."
              : "No APK can be installed until the sandbox and clean reset are verified."}
          </p>
        </div>
        {!workspace?.installation_enabled && (
          <button className="secondary-button" type="button" onClick={onOpenReadiness}>
            <RotateCcw aria-hidden="true" />
            Open readiness
          </button>
        )}
      </section>

      <section className="sandbox-summary" aria-label="Dynamic run totals">
        <div><span>APK samples</span><strong>{workspace?.summary.sample_count ?? 0}</strong></div>
        <div><span>Runs</span><strong>{workspace?.summary.run_count ?? 0}</strong></div>
        <div><span>Active</span><strong>{workspace?.summary.active_count ?? 0}</strong></div>
        <div><span>Observed events</span><strong>{workspace?.summary.observed_event_count ?? 0}</strong></div>
      </section>

      {loading && !workspace ? (
        <div className="sandbox-loading">
          <LoaderCircle className="spin" aria-hidden="true" />
          <span>Loading dynamic run records...</span>
        </div>
      ) : !workspace?.samples.length ? (
        <section className="dynamic-empty">
          <CircleDashed aria-hidden="true" />
          <h2>No APK samples available</h2>
          <p>Preserve an APK in a case and complete static analysis first.</p>
        </section>
      ) : (
        <div className="dynamic-workspace">
          <aside className="dynamic-sample-rail" aria-label="APK samples">
            <div className="dynamic-section-heading">
              <span>Run scope</span>
              <h2>APK samples</h2>
            </div>
            {workspace.samples.map((sample) => (
              <button
                type="button"
                className={sample.sample_id === selectedId ? "selected" : ""}
                key={sample.sample_id}
                onClick={() => selectSample(sample)}
              >
                <FileCheck2 aria-hidden="true" />
                <span>
                  <strong>{sample.apk_filename}</strong>
                  <small>{sample.case_number} | {label(sample.dynamic_status)}</small>
                </span>
              </button>
            ))}
          </aside>

          <section className="dynamic-results">
            {selected && (
              <>
                <div className="dynamic-run-header">
                  <div>
                    <span>{selected.case_number}</span>
                    <h2>{selected.apk_filename}</h2>
                    <code title={selected.sha256}>{selected.sha256}</code>
                  </div>
                  <button
                    className="primary-button"
                    type="button"
                    disabled={!canStart}
                    title={
                      !workspace.installation_enabled
                        ? "Sandbox readiness must pass first"
                        : !staticReady
                          ? "Static analysis must complete first"
                          : activeRun
                            ? "A run is already active"
                            : "Start a bounded automated run"
                    }
                    onClick={() => void startRun()}
                  >
                    {starting ? (
                      <LoaderCircle className="spin" aria-hidden="true" />
                    ) : (
                      <Play aria-hidden="true" />
                    )}
                    {starting ? "Starting..." : "Start automated run"}
                  </button>
                </div>

                {!latestRun ? (
                  <div className="dynamic-empty compact">
                    <Workflow aria-hidden="true" />
                    <h2>No automated runs</h2>
                    <p>
                      {workspace.installation_enabled && staticReady
                        ? "This APK is ready for its first bounded sandbox run."
                        : "Resolve the safety gate and static analysis prerequisites."}
                    </p>
                  </div>
                ) : (
                  <RunRecord
                    run={latestRun}
                    cancelling={cancelling}
                    onCancel={() => void stopRun(latestRun)}
                  />
                )}

                {selected.runs.length > 1 && (
                  <section className="dynamic-history">
                    <div className="dynamic-section-heading">
                      <span>Audit trail</span>
                      <h2>Earlier runs</h2>
                    </div>
                    {selected.runs.slice(1).map((run) => (
                      <div key={run.id}>
                        <span className={`dynamic-status ${run.status}`}>{label(run.status)}</span>
                        <strong>{DATE_FORMAT.format(new Date(run.created_at))}</strong>
                        <span>{run.events.length} events | {run.artifacts.length} artifacts</span>
                      </div>
                    ))}
                  </section>
                )}
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function RunRecord({
  run,
  cancelling,
  onCancel
}: {
  run: DynamicRun;
  cancelling: boolean;
  onCancel: () => void;
}) {
  const isActive = ACTIVE_STATUSES.has(run.status);
  return (
    <div className="dynamic-run-record" aria-live="polite">
      <section className="dynamic-progress">
        <div>
          <span className={`dynamic-status ${run.status}`}>{label(run.status)}</span>
          <strong>{run.message}</strong>
          <span>{run.progress}%</span>
        </div>
        <progress max={100} value={run.progress} />
        <dl>
          <div><dt>Package</dt><dd>{run.package_name}</dd></div>
          <div><dt>Run limit</dt><dd>{run.run_timeout_seconds} seconds</dd></div>
          <div><dt>Cleanup</dt><dd>{label(run.cleanup_status)}</dd></div>
          <div><dt>Started</dt><dd>{DATE_FORMAT.format(new Date(run.created_at))}</dd></div>
        </dl>
        {isActive && (
          <button
            className="secondary-button"
            type="button"
            disabled={cancelling}
            onClick={onCancel}
          >
            {cancelling ? <LoaderCircle className="spin" aria-hidden="true" /> : <Square aria-hidden="true" />}
            {cancelling ? "Stopping..." : "Cancel run"}
          </button>
        )}
        {run.error_message && (
          <p className="dynamic-run-error">
            <AlertTriangle aria-hidden="true" />
            {run.error_message}
          </p>
        )}
      </section>

      <section className="dynamic-collectors">
        <div className="dynamic-section-heading">
          <span>Collection pipeline</span>
          <h2>Collectors</h2>
        </div>
        <div>
          {run.collectors.map((collector) => (
            <article key={collector.name}>
              {collector.status === "completed" ? (
                <CheckCircle2 aria-hidden="true" />
              ) : collector.status === "running" ? (
                <LoaderCircle className="spin" aria-hidden="true" />
              ) : (
                <CircleDashed aria-hidden="true" />
              )}
              <span>
                <strong>{label(collector.name)}</strong>
                <small>{collector.detail}</small>
              </span>
              <em>{label(collector.status)}</em>
            </article>
          ))}
        </div>
      </section>

      <section className="dynamic-observations">
        <div className="dynamic-section-heading">
          <span>Observed in sandbox</span>
          <h2>Runtime observations</h2>
        </div>
        {run.events.length ? (
          <div>
            {run.events.map((event) => (
              <article key={event.id}>
                <Gauge aria-hidden="true" />
                <div>
                  <strong>{label(event.event_type)}</strong>
                  <p>{detailText(event.detail)}</p>
                  <span>{label(event.category)} | {event.source} | {event.confidence} confidence</span>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <p className="dynamic-section-empty">No runtime events were preserved in this run.</p>
        )}
      </section>

      <section className="dynamic-artifacts">
        <div className="dynamic-section-heading">
          <span>Integrity verified</span>
          <h2>Preserved artifacts</h2>
        </div>
        {run.artifacts.length ? (
          <div>
            {run.artifacts.map((artifact) => (
              <article key={artifact.id}>
                <Hash aria-hidden="true" />
                <div>
                  <strong>{artifact.filename}</strong>
                  <span>{label(artifact.artifact_type)} | {formatBytes(artifact.file_size)}</span>
                  <code title={artifact.sha256}>{artifact.sha256}</code>
                </div>
                <ArtifactActions artifact={artifact} />
              </article>
            ))}
          </div>
        ) : (
          <p className="dynamic-section-empty">No artifacts have been preserved yet.</p>
        )}
      </section>

      <section className="dynamic-limitations">
        <AlertTriangle aria-hidden="true" />
        <div>
          <strong>Runtime evidence limits</strong>
          <p>
            The run is time-bounded. Login-only, delayed, anti-emulator, encrypted,
            certificate-pinned, hardware-dependent, or user-driven behavior may not
            appear. Observations do not identify an operator.
          </p>
        </div>
      </section>
    </div>
  );
}
