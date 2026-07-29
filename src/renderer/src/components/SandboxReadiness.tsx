import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  Cpu,
  HardDrive,
  KeyRound,
  LoaderCircle,
  LockKeyhole,
  MemoryStick,
  Network,
  MonitorPlay,
  UserRoundCheck,
  RefreshCw,
  RotateCcw,
  ServerCog,
  ShieldCheck,
  Smartphone,
  Wrench
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  cancelSandboxReset,
  getSandboxResetJob,
  loadSandboxWorkspace,
  runSandboxChecks,
  selectSandboxProfile,
  verifySandboxReset
} from "../api";
import type {
  SandboxCheck,
  SandboxCheckCategory,
  SandboxCheckStatus,
  SandboxProfileCandidate,
  SandboxResetJob,
  SandboxWorkspace
} from "../types";

interface SandboxReadinessProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  onOpenRuns: () => void;
  onOpenGuided: () => void;
}

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

const CATEGORY_LABELS: Record<SandboxCheckCategory, string> = {
  host: "Host capacity",
  tools: "Android tools",
  profile: "Disposable profile",
  isolation: "Network isolation",
  reset: "Clean reset proof"
};

const CATEGORY_ICONS: Record<
  SandboxCheckCategory,
  typeof ServerCog
> = {
  host: Cpu,
  tools: ServerCog,
  profile: Smartphone,
  isolation: Network,
  reset: RotateCcw
};

const STATUS_LABELS: Record<SandboxCheckStatus, string> = {
  passed: "Passed",
  warning: "Warning",
  blocked: "Blocked",
  not_checked: "Not checked"
};

const RESET_PREREQUISITES = new Set([
  "host-os",
  "host-ram",
  "host-disk",
  "android-sdk",
  "adb-tool",
  "emulator-tool",
  "avdmanager-tool",
  "virtualization",
  "approved-profile",
  "disposable-image",
  "stale-locks",
  "network-isolation"
]);

function formatBytes(value?: number | null): string {
  if (value === null || value === undefined) return "Not measured";
  return `${(value / 1024 ** 3).toFixed(1)} GB`;
}

function CheckMark({ status }: { status: SandboxCheckStatus }) {
  if (status === "passed") {
    return <CheckCircle2 aria-hidden="true" />;
  }
  if (status === "blocked" || status === "warning") {
    return <AlertTriangle aria-hidden="true" />;
  }
  return <CircleDashed aria-hidden="true" />;
}

function SafetyCheckRow({ check }: { check: SandboxCheck }) {
  return (
    <div className={`sandbox-check-row ${check.status}`}>
      <span className="sandbox-check-mark">
        <CheckMark status={check.status} />
      </span>
      <div className="sandbox-check-copy">
        <div>
          <strong>{check.label}</strong>
          <span className={`sandbox-state-label ${check.status}`}>
            {STATUS_LABELS[check.status]}
          </span>
        </div>
        <p>{check.detail}</p>
        {check.repair_guidance && check.status !== "passed" && (
          <div className="sandbox-repair">
            <Wrench aria-hidden="true" />
            <span>{check.repair_guidance}</span>
          </div>
        )}
      </div>
    </div>
  );
}

function ProfileOption({
  profile,
  selected,
  busy,
  onSelect
}: {
  profile: SandboxProfileCandidate;
  selected: boolean;
  busy: boolean;
  onSelect: () => void;
}) {
  return (
    <div className={`sandbox-profile-option ${selected ? "selected" : ""}`}>
      <div className="sandbox-profile-icon">
        <Smartphone aria-hidden="true" />
      </div>
      <div>
        <strong>{profile.avd_name}</strong>
        <span>
          Android API {profile.android_api ?? "unknown"} /{" "}
          {profile.architecture ?? "architecture unknown"}
        </span>
        <span>
          {profile.play_store_enabled
            ? "Google Play image"
            : "No Google Play detected"}
        </span>
      </div>
      {selected ? (
        <span className="sandbox-selected-profile">
          <CheckCircle2 aria-hidden="true" />
          Approved
        </span>
      ) : (
        <button
          className="secondary-button compact"
          type="button"
          disabled={busy}
          onClick={onSelect}
        >
          <KeyRound aria-hidden="true" />
          Approve
        </button>
      )}
    </div>
  );
}

export function SandboxReadiness({
  apiBaseUrl,
  serviceError,
  onOpenRuns,
  onOpenGuided
}: SandboxReadinessProps) {
  const [workspace, setWorkspace] = useState<SandboxWorkspace | null>(null);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [repairing, setRepairing] = useState(false);
  const [resetJob, setResetJob] = useState<SandboxResetJob | null>(null);
  const [selecting, setSelecting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const performChecks = useCallback(async () => {
    if (!apiBaseUrl) return;
    setChecking(true);
    setError(null);
    try {
      setWorkspace(await runSandboxChecks(apiBaseUrl));
    } catch (checkError) {
      setError(
        checkError instanceof Error
          ? checkError.message
          : "Sandbox checks could not be completed."
      );
    } finally {
      setChecking(false);
    }
  }, [apiBaseUrl]);

  useEffect(() => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    loadSandboxWorkspace(apiBaseUrl, controller.signal)
      .then((loaded) => {
        setWorkspace(loaded);
        if (loaded.state === "not_checked") {
          void performChecks();
        }
      })
      .catch((loadError) => {
        if (loadError instanceof DOMException && loadError.name === "AbortError") {
          return;
        }
        setError(
          loadError instanceof Error
            ? loadError.message
            : "Sandbox readiness could not be loaded."
        );
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, [apiBaseUrl, performChecks]);

  const selectProfile = async (profile: SandboxProfileCandidate) => {
    if (!apiBaseUrl) return;
    setSelecting(profile.avd_name);
    setError(null);
    try {
      setWorkspace(await selectSandboxProfile(apiBaseUrl, profile.avd_name));
    } catch (profileError) {
      setError(
        profileError instanceof Error
          ? profileError.message
          : "The emulator profile could not be approved."
      );
    } finally {
      setSelecting(null);
    }
  };

  const verifyReset = async () => {
    if (!apiBaseUrl) return;
    setRepairing(true);
    setError(null);
    try {
      const job = await verifySandboxReset(apiBaseUrl);
      setResetJob(job);
      if (job.status === "completed") {
        setWorkspace(await runSandboxChecks(apiBaseUrl));
        setRepairing(false);
      } else if (job.status === "failed" || job.status === "cancelled") {
        setRepairing(false);
        if (job.error_message) setError(job.error_message);
      }
    } catch (resetError) {
      setError(
        resetError instanceof Error
          ? resetError.message
          : "The clean reset could not be verified."
      );
      setRepairing(false);
    }
  };

  useEffect(() => {
    if (
      !apiBaseUrl ||
      !resetJob ||
      !["queued", "running"].includes(resetJob.status)
    ) {
      return;
    }
    const timer = window.setTimeout(() => {
      void getSandboxResetJob(apiBaseUrl, resetJob.id)
        .then(async (job) => {
          setResetJob(job);
          if (job.status === "completed") {
            setWorkspace(await runSandboxChecks(apiBaseUrl));
            setRepairing(false);
          } else if (job.status === "failed" || job.status === "cancelled") {
            setRepairing(false);
            if (job.error_message) setError(job.error_message);
          }
        })
        .catch((jobError) => {
          setRepairing(false);
          setError(
            jobError instanceof Error
              ? jobError.message
              : "The clean reset status could not be loaded."
          );
        });
    }, 750);
    return () => window.clearTimeout(timer);
  }, [apiBaseUrl, resetJob]);

  const cancelReset = async () => {
    if (!apiBaseUrl || !resetJob) return;
    try {
      const job = await cancelSandboxReset(apiBaseUrl, resetJob.id);
      setResetJob(job);
      if (job.status === "cancelled") setRepairing(false);
    } catch (cancelError) {
      setError(
        cancelError instanceof Error
          ? cancelError.message
          : "The clean reset could not be cancelled."
      );
    }
  };

  const groupedChecks = useMemo(() => {
    const groups = new Map<SandboxCheckCategory, SandboxCheck[]>();
    for (const category of Object.keys(CATEGORY_LABELS) as SandboxCheckCategory[]) {
      groups.set(category, []);
    }
    for (const check of workspace?.checks ?? []) {
      groups.get(check.category)?.push(check);
    }
    return groups;
  }, [workspace]);

  const canVerifyReset =
    Boolean(workspace?.selected_profile) &&
    [...RESET_PREREQUISITES].every((key) =>
      workspace?.checks.some(
        (check) => check.key === key && check.status === "passed"
      )
    );
  const resetActive =
    resetJob?.status === "queued" || resetJob?.status === "running";
  const busy = loading || checking || repairing || resetActive || selecting !== null;
  const blocked = workspace?.summary.blocked ?? 0;
  const state = checking
    ? "checking"
    : repairing
      ? "repairing"
      : workspace?.state ?? "not_checked";

  return (
    <div className="sandbox-page">
      <div className="sandbox-mode-tabs" role="tablist" aria-label="Sandbox mode">
        <button type="button" role="tab" aria-selected="true">
          <ShieldCheck aria-hidden="true" />
          Readiness
        </button>
        <button
          type="button"
          role="tab"
          aria-selected="false"
          onClick={onOpenRuns}
        >
          <MonitorPlay aria-hidden="true" />
          Automated runs
        </button>
        <button
          type="button"
          role="tab"
          aria-selected="false"
          onClick={onOpenGuided}
        >
          <UserRoundCheck aria-hidden="true" />
          Guided session
        </button>
      </div>
      <header className="page-header sandbox-header">
        <div>
          <p className="eyebrow">DYNAMIC SANDBOX READINESS</p>
          <h1>Sandbox safety gate</h1>
          <p className="page-summary">
            Isolated Android environment verification
          </p>
        </div>
        <button
          className="secondary-button"
          type="button"
          disabled={!apiBaseUrl || busy}
          onClick={() => void performChecks()}
        >
          <RefreshCw className={checking ? "spin" : ""} aria-hidden="true" />
          {checking ? "Checking..." : "Run safety checks"}
        </button>
      </header>

      {(serviceError || error) && (
        <section className="sandbox-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error ?? serviceError}</span>
        </section>
      )}

      <section
        className={`sandbox-gate ${workspace?.installation_enabled ? "ready" : "blocked"}`}
        aria-live="polite"
      >
        <div className="sandbox-gate-icon">
          {workspace?.installation_enabled ? (
            <ShieldCheck aria-hidden="true" />
          ) : (
            <LockKeyhole aria-hidden="true" />
          )}
        </div>
        <div>
          <span>APK installation gate</span>
          <h2>
            {workspace?.installation_enabled
              ? "Sandbox ready"
              : state === "checking" || state === "repairing"
                ? "Verification in progress"
                : "Installation locked"}
          </h2>
          <p>
            {workspace?.installation_enabled
              ? "Every mandatory isolation and reset check has passed."
              : blocked > 0
                ? `${blocked} blocking check${blocked === 1 ? "" : "s"} must be resolved.`
                : "Safety checks must pass before an APK can enter the emulator."}
          </p>
        </div>
        <span className={`sandbox-overall-state ${state}`}>{state.replace("_", " ")}</span>
      </section>

      <section className="sandbox-summary" aria-label="Sandbox check totals">
        <div>
          <span>Passed</span>
          <strong>{workspace?.summary.passed ?? 0}</strong>
        </div>
        <div>
          <span>Blocked</span>
          <strong>{workspace?.summary.blocked ?? 0}</strong>
        </div>
        <div>
          <span>Not checked</span>
          <strong>{workspace?.summary.not_checked ?? 0}</strong>
        </div>
        <div>
          <span>Last checked</span>
          <strong>
            {workspace?.last_checked_at
              ? DATE_FORMAT.format(new Date(workspace.last_checked_at))
              : "Pending"}
          </strong>
        </div>
      </section>

      <div className="sandbox-workspace">
        <section className="sandbox-checks" aria-busy={busy}>
          <div className="sandbox-section-heading">
            <div>
              <span>Readiness record</span>
              <h2>Safety checks</h2>
            </div>
            {busy && <LoaderCircle className="spin" aria-hidden="true" />}
          </div>
          {loading && !workspace ? (
            <div className="sandbox-loading">
              <LoaderCircle className="spin" aria-hidden="true" />
              <span>Loading readiness records...</span>
            </div>
          ) : workspace?.checks.length ? (
            [...groupedChecks.entries()].map(([category, checks]) => {
              if (!checks.length) return null;
              const CategoryIcon = CATEGORY_ICONS[category];
              return (
                <div className="sandbox-check-group" key={category}>
                  <div className="sandbox-check-group-heading">
                    <CategoryIcon aria-hidden="true" />
                    <h3>{CATEGORY_LABELS[category]}</h3>
                  </div>
                  {checks.map((check) => (
                    <SafetyCheckRow check={check} key={check.key} />
                  ))}
                </div>
              );
            })
          ) : (
            <div className="sandbox-empty">
              <CircleDashed aria-hidden="true" />
              <h2>No readiness record</h2>
              <p>Run the safety checks to inspect this workstation.</p>
            </div>
          )}
        </section>

        <aside className="sandbox-side">
          <section className="sandbox-panel">
            <div className="sandbox-panel-heading">
              <div>
                <span>Android target</span>
                <h2>Disposable profile</h2>
              </div>
              <Smartphone aria-hidden="true" />
            </div>
            {workspace?.profiles.length ? (
              <div className="sandbox-profile-list">
                {workspace.profiles.map((profile) => (
                  <ProfileOption
                    key={profile.avd_name}
                    profile={profile}
                    busy={busy}
                    selected={
                      workspace.selected_profile?.avd_name === profile.avd_name
                    }
                    onSelect={() => void selectProfile(profile)}
                  />
                ))}
              </div>
            ) : (
              <div className="sandbox-panel-empty">
                <Smartphone aria-hidden="true" />
                <strong>No Android emulator profiles detected</strong>
                <span>
                  Install an Android system image and create an AVD in Android Studio.
                </span>
              </div>
            )}
          </section>

          <section className="sandbox-panel">
            <div className="sandbox-panel-heading">
              <div>
                <span>Baseline state</span>
                <h2>Clean reset</h2>
              </div>
              <RotateCcw aria-hidden="true" />
            </div>
            <dl className="sandbox-profile-facts">
              <div>
                <dt>Profile</dt>
                <dd>{workspace?.selected_profile?.avd_name ?? "Not selected"}</dd>
              </div>
              <div>
                <dt>Snapshot</dt>
                <dd>
                  {workspace?.selected_profile?.clean_snapshot_name ??
                    "Not verified"}
                </dd>
              </div>
              <div>
                <dt>Verified</dt>
                <dd>
                  {workspace?.selected_profile?.clean_snapshot_verified_at
                    ? DATE_FORMAT.format(
                        new Date(
                          workspace.selected_profile.clean_snapshot_verified_at
                        )
                      )
                    : "Not verified"}
                </dd>
              </div>
            </dl>
            <button
              className="primary-button sandbox-reset-button"
              type="button"
              disabled={!canVerifyReset || busy}
              onClick={() => void verifyReset()}
            >
              {repairing ? (
                <LoaderCircle className="spin" aria-hidden="true" />
              ) : (
                <RotateCcw aria-hidden="true" />
              )}
              {repairing ? "Verifying reset..." : "Verify clean reset"}
            </button>
            {resetJob && (
              <div className="sandbox-reset-progress" aria-live="polite">
                <div>
                  <span>{resetJob.message}</span>
                  <strong>{resetJob.progress}%</strong>
                </div>
                <progress max={100} value={resetJob.progress} />
                {resetActive && (
                  <button
                    className="text-button"
                    type="button"
                    onClick={() => void cancelReset()}
                  >
                    Cancel verification
                  </button>
                )}
              </div>
            )}
          </section>

          <section className="sandbox-panel">
            <div className="sandbox-panel-heading">
              <div>
                <span>Detected capacity</span>
                <h2>Host record</h2>
              </div>
              <HardDrive aria-hidden="true" />
            </div>
            <dl className="sandbox-profile-facts">
              <div>
                <dt>
                  <MemoryStick aria-hidden="true" />
                  Physical RAM
                </dt>
                <dd>{formatBytes(workspace?.host.physical_memory_bytes)}</dd>
              </div>
              <div>
                <dt>
                  <HardDrive aria-hidden="true" />
                  Free disk
                </dt>
                <dd>{formatBytes(workspace?.host.free_disk_bytes)}</dd>
              </div>
            </dl>
          </section>

          <section className="sandbox-panel">
            <div className="sandbox-panel-heading">
              <div>
                <span>Version evidence</span>
                <h2>Android tools</h2>
              </div>
              <ServerCog aria-hidden="true" />
            </div>
            <dl className="sandbox-tool-list">
              {Object.entries(workspace?.tool_versions ?? {}).map(
                ([tool, version]) => (
                  <div key={tool}>
                    <dt>{tool}</dt>
                    <dd>{version ?? "Not detected"}</dd>
                  </div>
                )
              )}
              {!Object.keys(workspace?.tool_versions ?? {}).length && (
                <div>
                  <dt>Tools</dt>
                  <dd>Not checked</dd>
                </div>
              )}
            </dl>
          </section>
        </aside>
      </div>
    </div>
  );
}
