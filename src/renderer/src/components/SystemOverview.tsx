import {
  AlertTriangle,
  FolderOpen,
  RefreshCw,
  ServerCog
} from "lucide-react";
import { StatusMark } from "./StatusMark";
import type {
  BackendState,
  HealthResponse,
  ReadinessResponse
} from "../types";

interface SystemOverviewProps {
  backend: BackendState;
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onRestart: () => void;
  onCreateCase: () => void;
}

export function SystemOverview({
  backend,
  health,
  readiness,
  loading,
  error,
  onRefresh,
  onRestart,
  onCreateCase
}: SystemOverviewProps) {
  return (
    <>
      <header className="page-header">
        <div>
          <p className="eyebrow">SYSTEM OVERVIEW</p>
          <h1>Investigation workspace</h1>
          <p className="page-summary">
            Local services and evidence storage readiness
          </p>
        </div>
        <button
          className="icon-button"
          type="button"
          onClick={onRefresh}
          disabled={loading}
          aria-busy={loading}
          aria-label="Refresh system status"
          title="Refresh system status"
        >
          <RefreshCw className={loading ? "spin" : ""} />
        </button>
      </header>

      {error && (
        <section className="error-band" role="alert">
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>Local service unavailable</strong>
            <p>{error}</p>
          </div>
          <button className="secondary-button" onClick={onRestart} type="button">
            <RefreshCw aria-hidden="true" />
            Restart service
          </button>
        </section>
      )}

      <section className="status-section" aria-labelledby="readiness-heading">
        <div className="section-heading">
          <div>
            <h2 id="readiness-heading">System readiness</h2>
            <p>{backend.message}</p>
          </div>
          <span
            className={`service-state ${backend.status}`}
            aria-label={`Service status: ${backend.status}`}
          >
            {backend.status}
          </span>
        </div>

        {loading && !readiness ? (
          <div className="loading-state" aria-live="polite">
            <RefreshCw className="spin" aria-hidden="true" />
            <span>Checking local services...</span>
          </div>
        ) : readiness ? (
          <div className="readiness-list">
            {readiness.checks.map((check) => (
              <div className="readiness-row" key={check.id}>
                <StatusMark status={check.status} />
                <div>
                  <strong>{check.label}</strong>
                  <span>{check.detail}</span>
                </div>
                <span className={`readiness-label ${check.status}`}>
                  {check.status.replace("_", " ")}
                </span>
              </div>
            ))}
          </div>
        ) : (
          !error && (
            <div className="loading-state">
              <ServerCog aria-hidden="true" />
              <span>Waiting for local service status...</span>
            </div>
          )
        )}
      </section>

      <section className="workspace-empty" aria-labelledby="workspace-heading">
        <FolderOpen aria-hidden="true" />
        <div>
          <h2 id="workspace-heading">No case selected</h2>
          <p>Case records will appear here after a case is created.</p>
        </div>
        <button className="primary-button" type="button" onClick={onCreateCase}>
          Open case intake
        </button>
      </section>

      <footer className="system-foot">
        <span>Service {health?.version ?? "not connected"}</span>
        <span>Database {health?.database ?? "not connected"}</span>
      </footer>
    </>
  );
}
