import { Component, ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  failed: boolean;
}

export class AppErrorBoundary extends Component<Props, State> {
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    const statePromise = window.apkAnalysis?.getBackendState();
    void statePromise?.then((state) => {
      if (!state?.apiBaseUrl) {
        return;
      }
      void fetch(`${state.apiBaseUrl}/api/v1/audit/events`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "renderer_error",
          detail: `${error.message}\n${info.componentStack ?? ""}`
        })
      });
    });
  }

  render() {
    if (!this.state.failed) {
      return this.props.children;
    }

    return (
      <main className="fatal-error">
        <AlertTriangle aria-hidden="true" />
        <h1>The workspace could not be displayed</h1>
        <p>The error was recorded locally when the service was available.</p>
        <button
          className="primary-button"
          type="button"
          onClick={() => window.location.reload()}
        >
          <RefreshCw aria-hidden="true" />
          Reload application
        </button>
      </main>
    );
  }
}
