import {
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  Bookmark,
  CheckCircle2,
  CircleDashed,
  Eye,
  FileCheck2,
  FolderOpen,
  Home,
  Image,
  Keyboard,
  LoaderCircle,
  LockKeyhole,
  MonitorPlay,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Square,
  StickyNote,
  UserRoundCheck
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  loadGuidedWorkspace,
  sendGuidedAction,
  startGuidedSession
} from "../api";
import type {
  GuidedActionInput,
  GuidedArtifact,
  GuidedSample,
  GuidedSession,
  GuidedWorkspace
} from "../types";

interface GuidedSessionWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialSampleId: string | null;
  onOpenReadiness: () => void;
  onOpenAutomated: () => void;
  onSelectSample: (sampleId: string) => void;
}

const ACTIVE = new Set(["waiting", "starting", "active", "paused", "stopping"]);
const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

const SYNTHETIC_LABELS: Record<string, string> = {
  test_name: "Test name",
  test_email: "Test email",
  test_phone: "Test phone",
  test_password: "Test password",
  test_message: "Test message"
};

function label(value: string): string {
  return value.replaceAll("_", " ");
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 ** 2).toFixed(1)} MB`;
}

function ArtifactActions({ artifact }: { artifact: GuidedArtifact }) {
  return (
    <div className="guided-artifact-actions">
      <button
        className="table-icon-button"
        type="button"
        title="Open preserved artifact"
        aria-label={`Open ${artifact.filename}`}
        onClick={() => void window.apkAnalysis.openReportFile(artifact.local_path)}
      >
        <Eye aria-hidden="true" />
      </button>
      <button
        className="table-icon-button"
        type="button"
        title="Show in evidence folder"
        aria-label={`Show ${artifact.filename} in folder`}
        onClick={() => void window.apkAnalysis.showReportFile(artifact.local_path)}
      >
        <FolderOpen aria-hidden="true" />
      </button>
    </div>
  );
}

export function GuidedSessionWorkspace({
  apiBaseUrl,
  serviceError,
  initialSampleId,
  onOpenReadiness,
  onOpenAutomated,
  onSelectSample
}: GuidedSessionWorkspaceProps) {
  const [workspace, setWorkspace] = useState<GuidedWorkspace | null>(null);
  const [selectedId, setSelectedId] = useState(initialSampleId);
  const [consented, setConsented] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bookmarkTitle, setBookmarkTitle] = useState("");
  const [bookmarkNote, setBookmarkNote] = useState("");
  const [officerNote, setOfficerNote] = useState("");
  const [confirmEmergency, setConfirmEmergency] = useState(false);
  const [frameNonce, setFrameNonce] = useState(Date.now());

  const refresh = useCallback(async (signal?: AbortSignal) => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    try {
      const loaded = await loadGuidedWorkspace(apiBaseUrl, signal);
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
      setFrameNonce(Date.now());
      setError(null);
    } catch (loadError) {
      if (loadError instanceof DOMException && loadError.name === "AbortError") {
        return;
      }
      setError(
        loadError instanceof Error
          ? loadError.message
          : "Guided sessions could not be loaded."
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

  const hasActiveSession = Boolean(workspace?.summary.active_count);
  useEffect(() => {
    if (!hasActiveSession) return;
    const timer = window.setInterval(() => void refresh(), 750);
    return () => window.clearInterval(timer);
  }, [hasActiveSession, refresh]);

  const selected = useMemo(
    () =>
      workspace?.samples.find((sample) => sample.sample_id === selectedId) ??
      null,
    [selectedId, workspace]
  );
  const session = selected?.sessions[0] ?? null;
  const sessionActive = Boolean(session && ACTIVE.has(session.status));
  const staticReady =
    selected?.static_status === "completed" ||
    selected?.static_status === "partial";
  const canStart = Boolean(
    apiBaseUrl &&
      selected &&
      staticReady &&
      workspace?.installation_enabled &&
      !hasActiveSession &&
      consented &&
      !busy
  );

  const chooseSample = (sample: GuidedSample) => {
    setSelectedId(sample.sample_id);
    setConsented(false);
    onSelectSample(sample.sample_id);
  };

  const start = async () => {
    if (!apiBaseUrl || !selected || !canStart) return;
    setBusy(true);
    setError(null);
    try {
      await startGuidedSession(apiBaseUrl, selected.sample_id, consented);
      await refresh();
    } catch (startError) {
      setError(
        startError instanceof Error
          ? startError.message
          : "The guided session could not be started."
      );
    } finally {
      setBusy(false);
    }
  };

  const action = async (input: GuidedActionInput) => {
    if (!apiBaseUrl || !session || busy) return;
    setBusy(true);
    setError(null);
    try {
      await sendGuidedAction(apiBaseUrl, session.id, input);
      await refresh();
    } catch (actionError) {
      setError(
        actionError instanceof Error
          ? actionError.message
          : "The guided action could not be recorded."
      );
    } finally {
      setBusy(false);
    }
  };

  const tapFrame = (event: React.MouseEvent<HTMLImageElement>) => {
    if (!session || session.status !== "active") return;
    const bounds = event.currentTarget.getBoundingClientRect();
    void action({
      action_type: "tap",
      x: (event.clientX - bounds.left) / bounds.width,
      y: (event.clientY - bounds.top) / bounds.height
    });
  };

  const saveBookmark = async () => {
    if (!bookmarkTitle.trim()) return;
    await action({
      action_type: "bookmark",
      title: bookmarkTitle.trim(),
      note: bookmarkNote.trim()
    });
    setBookmarkTitle("");
    setBookmarkNote("");
  };

  const saveNote = async () => {
    if (!officerNote.trim()) return;
    await action({ action_type: "note", note: officerNote.trim() });
    setOfficerNote("");
  };

  return (
    <div className="sandbox-page guided-page">
      <div className="sandbox-mode-tabs" role="tablist" aria-label="Sandbox mode">
        <button type="button" role="tab" aria-selected="false" onClick={onOpenReadiness}>
          <ShieldCheck aria-hidden="true" />
          Readiness
        </button>
        <button type="button" role="tab" aria-selected="false" onClick={onOpenAutomated}>
          <MonitorPlay aria-hidden="true" />
          Automated runs
        </button>
        <button type="button" role="tab" aria-selected="true">
          <UserRoundCheck aria-hidden="true" />
          Guided session
        </button>
      </div>

      <header className="page-header sandbox-header">
        <div>
          <p className="eyebrow">GUIDED DYNAMIC ANALYSIS</p>
          <h1>Guided sandbox session</h1>
          <p className="page-summary">Controlled interaction with synthetic test data</p>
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
              ? "Guided execution available"
              : "Guided execution blocked"}
          </h2>
          <p>
            {workspace?.installation_enabled
              ? "A fresh safety check and clean snapshot are required at session start."
              : "The emulator cannot accept interaction until sandbox readiness passes."}
          </p>
        </div>
        {!workspace?.installation_enabled && (
          <button className="secondary-button" type="button" onClick={onOpenReadiness}>
            <RotateCcw aria-hidden="true" />
            Open readiness
          </button>
        )}
      </section>

      <section className="sandbox-summary" aria-label="Guided session totals">
        <div><span>APK samples</span><strong>{workspace?.summary.sample_count ?? 0}</strong></div>
        <div><span>Sessions</span><strong>{workspace?.summary.session_count ?? 0}</strong></div>
        <div><span>Actions</span><strong>{workspace?.summary.action_count ?? 0}</strong></div>
        <div><span>Bookmarks</span><strong>{workspace?.summary.bookmark_count ?? 0}</strong></div>
      </section>

      {loading && !workspace ? (
        <div className="sandbox-loading">
          <LoaderCircle className="spin" aria-hidden="true" />
          <span>Loading guided session records...</span>
        </div>
      ) : !workspace?.samples.length ? (
        <section className="dynamic-empty">
          <CircleDashed aria-hidden="true" />
          <h2>No APK samples available</h2>
          <p>Preserve an APK and complete static analysis first.</p>
        </section>
      ) : (
        <div className="guided-workspace">
          <aside className="guided-sample-rail" aria-label="APK samples">
            <div className="dynamic-section-heading">
              <span>Session scope</span>
              <h2>APK samples</h2>
            </div>
            {workspace.samples.map((sample) => (
              <button
                type="button"
                className={sample.sample_id === selectedId ? "selected" : ""}
                key={sample.sample_id}
                onClick={() => chooseSample(sample)}
              >
                <FileCheck2 aria-hidden="true" />
                <span>
                  <strong>{sample.apk_filename}</strong>
                  <small>{sample.case_number} | {sample.sessions.length} sessions</small>
                </span>
              </button>
            ))}
          </aside>

          <section className="guided-results">
            {selected && (
              <>
                <div className="guided-sample-header">
                  <div>
                    <span>{selected.case_number}</span>
                    <h2>{selected.apk_filename}</h2>
                    <code title={selected.sha256}>{selected.sha256}</code>
                  </div>
                  {sessionActive && session && (
                    <span className={`guided-status ${session.status}`}>
                      {label(session.status)}
                    </span>
                  )}
                </div>

                {!sessionActive ? (
                  <SessionConsent
                    installationEnabled={workspace.installation_enabled}
                    staticReady={staticReady}
                    consented={consented}
                    busy={busy}
                    previousSession={session}
                    onConsent={setConsented}
                    onStart={() => void start()}
                  />
                ) : session ? (
                  <ActiveSession
                    apiBaseUrl={apiBaseUrl}
                    session={session}
                    frameNonce={frameNonce}
                    busy={busy}
                    bookmarkTitle={bookmarkTitle}
                    bookmarkNote={bookmarkNote}
                    officerNote={officerNote}
                    confirmEmergency={confirmEmergency}
                    onTapFrame={tapFrame}
                    onAction={(input) => void action(input)}
                    onBookmarkTitle={setBookmarkTitle}
                    onBookmarkNote={setBookmarkNote}
                    onOfficerNote={setOfficerNote}
                    onSaveBookmark={() => void saveBookmark()}
                    onSaveNote={() => void saveNote()}
                    onConfirmEmergency={setConfirmEmergency}
                  />
                ) : null}
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function SessionConsent({
  installationEnabled,
  staticReady,
  consented,
  busy,
  previousSession,
  onConsent,
  onStart
}: {
  installationEnabled: boolean;
  staticReady: boolean;
  consented: boolean;
  busy: boolean;
  previousSession: GuidedSession | null;
  onConsent: (value: boolean) => void;
  onStart: () => void;
}) {
  return (
    <div className="guided-consent">
      <section className="guided-credential-warning">
        <ShieldAlert aria-hidden="true" />
        <div>
          <span>Mandatory data boundary</span>
          <h2>Never enter real credentials or case data</h2>
          <p>
            Do not use police, victim, banking, provider, or personal accounts.
            Keyboard and clipboard input are disabled; the session offers generated
            synthetic values only.
          </p>
        </div>
      </section>
      <label className="guided-consent-check">
        <input
          type="checkbox"
          checked={consented}
          onChange={(event) => onConsent(event.target.checked)}
        />
        <span>
          I will use only the generated synthetic identity, messages, files,
          location, and credentials.
        </span>
      </label>
      <button
        className="primary-button"
        type="button"
        disabled={!installationEnabled || !staticReady || !consented || busy}
        onClick={onStart}
      >
        {busy ? <LoaderCircle className="spin" aria-hidden="true" /> : <Play aria-hidden="true" />}
        {busy ? "Starting..." : "Start guided session"}
      </button>
      {previousSession && (
        <CompletedSession session={previousSession} />
      )}
    </div>
  );
}

function ActiveSession({
  apiBaseUrl,
  session,
  frameNonce,
  busy,
  bookmarkTitle,
  bookmarkNote,
  officerNote,
  confirmEmergency,
  onTapFrame,
  onAction,
  onBookmarkTitle,
  onBookmarkNote,
  onOfficerNote,
  onSaveBookmark,
  onSaveNote,
  onConfirmEmergency
}: {
  apiBaseUrl: string | null;
  session: GuidedSession;
  frameNonce: number;
  busy: boolean;
  bookmarkTitle: string;
  bookmarkNote: string;
  officerNote: string;
  confirmEmergency: boolean;
  onTapFrame: (event: React.MouseEvent<HTMLImageElement>) => void;
  onAction: (input: GuidedActionInput) => void;
  onBookmarkTitle: (value: string) => void;
  onBookmarkNote: (value: string) => void;
  onOfficerNote: (value: string) => void;
  onSaveBookmark: () => void;
  onSaveNote: () => void;
  onConfirmEmergency: (value: boolean) => void;
}) {
  const interactive = session.status === "active" && !busy;
  const syntheticValues = session.synthetic_profile.values;
  return (
    <div className="guided-session">
      <div className="guided-live-column">
        <section className="guided-live">
          <div className="dynamic-section-heading">
            <span>Isolated Android display</span>
            <h2>Live sandbox frame</h2>
          </div>
          <div className="guided-device-frame">
            {session.frame_available && apiBaseUrl ? (
              <img
                src={`${apiBaseUrl}/api/v1/guided-sessions/${encodeURIComponent(session.id)}/frame?t=${frameNonce}`}
                alt="Live Android sandbox"
                draggable="false"
                onDragStart={(event) => event.preventDefault()}
                onClick={onTapFrame}
              />
            ) : (
              <div>
                <LoaderCircle className="spin" aria-hidden="true" />
                <span>Waiting for the first sandbox frame...</span>
              </div>
            )}
          </div>
          <div className="guided-navigation" aria-label="Sandbox controls">
            <button type="button" disabled={!interactive} title="Android back" aria-label="Android back" onClick={() => onAction({ action_type: "back" })}>
              <ArrowLeft aria-hidden="true" />
            </button>
            <button type="button" disabled={!interactive} title="Android home" aria-label="Android home" onClick={() => onAction({ action_type: "home" })}>
              <Home aria-hidden="true" />
            </button>
            <button type="button" disabled={!interactive} title="Swipe up" aria-label="Swipe up" onClick={() => onAction({ action_type: "swipe", start_x: 0.5, start_y: 0.75, end_x: 0.5, end_y: 0.25, duration_ms: 300 })}>
              <ArrowUp aria-hidden="true" />
            </button>
            <button type="button" disabled={!interactive} title="Swipe down" aria-label="Swipe down" onClick={() => onAction({ action_type: "swipe", start_x: 0.5, start_y: 0.25, end_x: 0.5, end_y: 0.75, duration_ms: 300 })}>
              <ArrowDown aria-hidden="true" />
            </button>
          </div>
        </section>

        <section className="guided-session-state">
          <div>
            <span className={`guided-status ${session.status}`}>{label(session.status)}</span>
            <strong>{session.message}</strong>
            <span>{session.progress}%</span>
          </div>
          <progress max={100} value={session.progress} />
          <div className="guided-session-actions">
            <button
              className="secondary-button"
              type="button"
              disabled={busy || session.status === "stopping"}
              onClick={() =>
                onAction({
                  action_type: session.status === "paused" ? "resume" : "pause"
                })
              }
            >
              {session.status === "paused" ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
              {session.status === "paused" ? "Resume" : "Pause"}
            </button>
            <button className="secondary-button" type="button" disabled={busy || session.status === "stopping"} onClick={() => onAction({ action_type: "stop" })}>
              <Square aria-hidden="true" />
              Stop and preserve
            </button>
            <button
              className="danger-button"
              type="button"
              disabled={busy || session.status === "stopping"}
              onClick={() => {
                if (confirmEmergency) {
                  onAction({ action_type: "emergency_stop" });
                  onConfirmEmergency(false);
                } else {
                  onConfirmEmergency(true);
                }
              }}
            >
              <ShieldAlert aria-hidden="true" />
              {confirmEmergency ? "Confirm emergency stop" : "Emergency stop"}
            </button>
          </div>
        </section>
      </div>

      <aside className="guided-tools">
        <section className="guided-tool">
          <div className="dynamic-section-heading">
            <span>{session.synthetic_profile.label}</span>
            <h2>Synthetic input</h2>
          </div>
          <div className="guided-synthetic-list">
            {Object.entries(syntheticValues).map(([key, value]) => (
              <button
                type="button"
                key={key}
                disabled={!interactive}
                onClick={() =>
                  onAction({
                    action_type: "synthetic_text",
                    synthetic_value_key: key
                  })
                }
              >
                <Keyboard aria-hidden="true" />
                <span>
                  <strong>{SYNTHETIC_LABELS[key] ?? label(key)}</strong>
                  <small>{key === "test_password" ? "Synthetic password" : value}</small>
                </span>
              </button>
            ))}
          </div>
        </section>

        <section className="guided-tool guided-bookmark-form">
          <div className="dynamic-section-heading">
            <span>Visual evidence</span>
            <h2>Add bookmark</h2>
          </div>
          <label>
            <span>Title</span>
            <input value={bookmarkTitle} maxLength={120} onChange={(event) => onBookmarkTitle(event.target.value)} placeholder="Permission prompt" />
          </label>
          <label>
            <span>Note</span>
            <textarea value={bookmarkNote} maxLength={1000} onChange={(event) => onBookmarkNote(event.target.value)} placeholder="Why this frame matters" />
          </label>
          <button className="secondary-button" type="button" disabled={!bookmarkTitle.trim() || busy || session.status === "stopping"} onClick={onSaveBookmark}>
            <Bookmark aria-hidden="true" />
            Capture bookmark
          </button>
        </section>

        <section className="guided-tool guided-note-form">
          <div className="dynamic-section-heading">
            <span>Officer record</span>
            <h2>Add note</h2>
          </div>
          <textarea value={officerNote} maxLength={1000} onChange={(event) => onOfficerNote(event.target.value)} placeholder="Observation kept outside the sandbox" />
          <button className="secondary-button" type="button" disabled={!officerNote.trim() || busy} onClick={onSaveNote}>
            <StickyNote aria-hidden="true" />
            Save note
          </button>
        </section>
      </aside>

      <SessionEvidence session={session} />
    </div>
  );
}

function CompletedSession({ session }: { session: GuidedSession }) {
  return (
    <section className="guided-completed">
      <div className="dynamic-section-heading">
        <span>Latest preserved session</span>
        <h2>{DATE_FORMAT.format(new Date(session.created_at))}</h2>
      </div>
      <div className="guided-completed-summary">
        <div><span>Status</span><strong>{label(session.status)}</strong></div>
        <div><span>Cleanup</span><strong>{label(session.cleanup_status)}</strong></div>
        <div><span>Actions</span><strong>{session.actions.length}</strong></div>
        <div><span>Bookmarks</span><strong>{session.bookmarks.length}</strong></div>
      </div>
      <SessionEvidence session={session} />
    </section>
  );
}

function SessionEvidence({ session }: { session: GuidedSession }) {
  return (
    <div className="guided-evidence">
      <section>
        <div className="dynamic-section-heading">
          <span>Auditable officer controls</span>
          <h2>Action history</h2>
        </div>
        {session.actions.length ? (
          <div className="guided-action-list">
            {session.actions.slice().reverse().map((action) => (
              <article key={action.id}>
                {action.result_status === "completed" ? <CheckCircle2 aria-hidden="true" /> : <CircleDashed aria-hidden="true" />}
                <div>
                  <strong>{label(action.action_type)}</strong>
                  <span>
                    {action.synthetic_value_key
                      ? `Generated ${SYNTHETIC_LABELS[action.synthetic_value_key] ?? action.synthetic_value_key}`
                      : action.result_detail ?? "Officer control recorded"}
                  </span>
                </div>
                <time>{DATE_FORMAT.format(new Date(action.occurred_at))}</time>
              </article>
            ))}
          </div>
        ) : (
          <p className="dynamic-section-empty">No guided actions recorded yet.</p>
        )}
      </section>
      <section>
        <div className="dynamic-section-heading">
          <span>Observed in guided sandbox</span>
          <h2>Evidence and bookmarks</h2>
        </div>
        {session.artifacts.length ? (
          <div className="guided-artifact-list">
            {session.artifacts.map((artifact) => (
              <article key={artifact.id}>
                {artifact.mime_type === "image/png" ? <Image aria-hidden="true" /> : <FileCheck2 aria-hidden="true" />}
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
          <p className="dynamic-section-empty">Artifacts will appear as the session is preserved.</p>
        )}
      </section>
    </div>
  );
}
