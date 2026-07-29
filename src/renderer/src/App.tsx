import { lazy, Suspense, useEffect } from "react";
import { recordAuditEvent } from "./api";
import { AppErrorBoundary } from "./components/AppErrorBoundary";
import { CaseDashboard } from "./components/CaseDashboard";
import { CaseIntake } from "./components/CaseIntake";
import { CaseWorkspace } from "./components/CaseWorkspace";
import { DynamicRunsWorkspace } from "./components/DynamicRunsWorkspace";
import { FindingsReview } from "./components/FindingsReview";
import { GuidedSessionWorkspace } from "./components/GuidedSessionWorkspace";
import { IndicatorsWorkspace } from "./components/IndicatorsWorkspace";
import { ReportsWorkspace } from "./components/ReportsWorkspace";
import { SandboxReadiness } from "./components/SandboxReadiness";
import { Sidebar } from "./components/Sidebar";
import { StaticAnalysis } from "./components/StaticAnalysis";
import { SystemOverview } from "./components/SystemOverview";
import { UnavailableFeature } from "./components/UnavailableFeature";
import {
  caseIdFromPath,
  dynamicSampleIdFromPath,
  findingSampleIdFromPath,
  findFeature,
  graphCaseIdFromPath,
  guidedSampleIdFromPath,
  indicatorSampleIdFromPath,
  reportCaseIdFromPath,
  staticSampleIdFromPath
} from "./featureRegistry";
import { useHashRoute } from "./hooks/useHashRoute";
import { useSystemStatus } from "./hooks/useSystemStatus";

const EvidenceGraphWorkspace = lazy(() =>
  import("./components/EvidenceGraphWorkspace").then((module) => ({
    default: module.EvidenceGraphWorkspace
  }))
);

function Workspace() {
  const [currentPath, navigate] = useHashRoute();
  const system = useSystemStatus();
  const feature = findFeature(currentPath);
  const caseId = caseIdFromPath(currentPath);
  const staticSampleId = staticSampleIdFromPath(currentPath);
  const findingSampleId = findingSampleIdFromPath(currentPath);
  const indicatorSampleId = indicatorSampleIdFromPath(currentPath);
  const reportCaseId = reportCaseIdFromPath(currentPath);
  const dynamicSampleId = dynamicSampleIdFromPath(currentPath);
  const guidedSampleId = guidedSampleIdFromPath(currentPath);
  const graphCaseId = graphCaseIdFromPath(currentPath);

  useEffect(() => {
    document.querySelector<HTMLElement>(".content")?.scrollTo(0, 0);
    document.querySelector<HTMLElement>(".sidebar nav")?.scrollTo(0, 0);
    window.scrollTo(0, 0);
  }, [currentPath]);

  useEffect(() => {
    if (!feature || !system.backend.apiBaseUrl) {
      return;
    }

    void recordAuditEvent(
      system.backend.apiBaseUrl,
      "feature_opened",
      feature.id
    );
  }, [feature, system.backend.apiBaseUrl]);

  let content;
  if (feature?.id === "overview") {
    content = (
      <SystemOverview
        backend={system.backend}
        health={system.health}
        readiness={system.readiness}
        loading={system.loading}
        error={system.error}
        onRefresh={() => void system.refresh()}
        onRestart={() => void system.restart()}
        onCreateCase={() => navigate("/new-case")}
      />
    );
  } else if (feature?.id === "cases" && caseId) {
    content = (
      <CaseWorkspace
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        caseId={caseId}
        onBack={() => navigate("/cases")}
        onAnalyzeSample={(sampleId) =>
          navigate(`/static-analysis/${encodeURIComponent(sampleId)}`)
        }
        onReviewFindings={(sampleId) =>
          navigate(`/findings/${encodeURIComponent(sampleId)}`)
        }
        onReviewIndicators={(sampleId) =>
          navigate(`/indicators/${encodeURIComponent(sampleId)}`)
        }
        onOpenReports={(caseId) =>
          navigate(`/reports/${encodeURIComponent(caseId)}`)
        }
        onOpenDynamic={(sampleId) =>
          navigate(`/sandbox/runs/${encodeURIComponent(sampleId)}`)
        }
        onOpenGuided={(sampleId) =>
          navigate(`/guided-run/${encodeURIComponent(sampleId)}`)
        }
        onOpenGraph={(caseId) =>
          navigate(`/evidence-graph/${encodeURIComponent(caseId)}`)
        }
      />
    );
  } else if (feature?.id === "cases") {
    content = (
      <CaseDashboard
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        onOpenCase={(id) => navigate(`/cases/${encodeURIComponent(id)}`)}
        onCreateCase={() => navigate("/new-case")}
        onOpenSandbox={() => navigate("/sandbox")}
      />
    );
  } else if (feature?.id === "new-case") {
    content = (
      <CaseIntake
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        onCancel={() => navigate("/cases")}
        onCompleted={(caseId) =>
          navigate(`/cases/${encodeURIComponent(caseId)}`)
        }
      />
    );
  } else if (feature?.id === "static-analysis") {
    content = (
      <StaticAnalysis
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialSampleId={staticSampleId}
        onCreateCase={() => navigate("/new-case")}
        onOpenCase={(caseId) =>
          navigate(`/cases/${encodeURIComponent(caseId)}`)
        }
        onSelectSample={(sampleId) =>
          navigate(`/static-analysis/${encodeURIComponent(sampleId)}`)
        }
      />
    );
  } else if (feature?.id === "findings") {
    content = (
      <FindingsReview
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialSampleId={findingSampleId}
        onCreateCase={() => navigate("/new-case")}
        onOpenCase={(caseId) =>
          navigate(`/cases/${encodeURIComponent(caseId)}`)
        }
        onOpenStatic={(sampleId) =>
          navigate(`/static-analysis/${encodeURIComponent(sampleId)}`)
        }
        onSelectSample={(sampleId) =>
          navigate(`/findings/${encodeURIComponent(sampleId)}`)
        }
      />
    );
  } else if (feature?.id === "indicators") {
    content = (
      <IndicatorsWorkspace
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialSampleId={indicatorSampleId}
        onCreateCase={() => navigate("/new-case")}
        onOpenCase={(caseId) =>
          navigate(`/cases/${encodeURIComponent(caseId)}`)
        }
        onOpenFindings={(sampleId) =>
          navigate(`/findings/${encodeURIComponent(sampleId)}`)
        }
        onOpenStatic={(sampleId) =>
          navigate(`/static-analysis/${encodeURIComponent(sampleId)}`)
        }
        onSelectSample={(sampleId) =>
          navigate(`/indicators/${encodeURIComponent(sampleId)}`)
        }
      />
    );
  } else if (feature?.id === "reports") {
    content = (
      <ReportsWorkspace
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialCaseId={reportCaseId}
        onCreateCase={() => navigate("/new-case")}
        onOpenCase={(caseId) =>
          navigate(`/cases/${encodeURIComponent(caseId)}`)
        }
        onSelectCase={(caseId) =>
          navigate(`/reports/${encodeURIComponent(caseId)}`)
        }
      />
    );
  } else if (feature?.id === "sandbox") {
    content = currentPath.startsWith("/sandbox/runs") ? (
      <DynamicRunsWorkspace
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialSampleId={dynamicSampleId}
        onOpenReadiness={() => navigate("/sandbox")}
        onOpenGuided={() => navigate("/guided-run")}
        onSelectSample={(sampleId) =>
          navigate(`/sandbox/runs/${encodeURIComponent(sampleId)}`)
        }
      />
    ) : (
      <SandboxReadiness
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        onOpenRuns={() => navigate("/sandbox/runs")}
        onOpenGuided={() => navigate("/guided-run")}
      />
    );
  } else if (feature?.id === "guided-run") {
    content = (
      <GuidedSessionWorkspace
        apiBaseUrl={system.backend.apiBaseUrl}
        serviceError={system.error}
        initialSampleId={guidedSampleId}
        onOpenReadiness={() => navigate("/sandbox")}
        onOpenAutomated={() => navigate("/sandbox/runs")}
        onSelectSample={(sampleId) =>
          navigate(`/guided-run/${encodeURIComponent(sampleId)}`)
        }
      />
    );
  } else if (feature?.id === "evidence-graph") {
    content = (
      <Suspense
        fallback={
          <div className="workspace-loading" aria-live="polite">
            <span>Loading evidence graph...</span>
          </div>
        }
      >
        <EvidenceGraphWorkspace
          apiBaseUrl={system.backend.apiBaseUrl}
          serviceError={system.error}
          initialCaseId={graphCaseId}
          onNavigate={navigate}
          onSelectCase={(selectedCaseId) =>
            navigate(
              selectedCaseId
                ? `/evidence-graph/${encodeURIComponent(selectedCaseId)}`
                : "/evidence-graph"
            )
          }
        />
      </Suspense>
    );
  } else if (feature && !feature.available) {
    content = (
      <UnavailableFeature feature={feature} onBack={() => navigate("/")} />
    );
  } else {
    content = (
      <UnavailableFeature
        feature={{
          id: "unknown",
          label: "Unknown destination",
          route: currentPath,
          phase: 1,
          phaseName: "Application Foundation",
          available: false
        }}
        onBack={() => navigate("/")}
      />
    );
  }

  return (
    <div className="app-shell">
      <Sidebar currentPath={currentPath} onNavigate={navigate} />
      <main className="content">{content}</main>
    </div>
  );
}

export default function App() {
  return (
    <AppErrorBoundary>
      <Workspace />
    </AppErrorBoundary>
  );
}
