import { useCallback, useEffect, useState } from "react";
import { loadSystemData } from "../api";
import type {
  BackendState,
  HealthResponse,
  ReadinessResponse
} from "../types";

interface SystemStatus {
  backend: BackendState;
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  restart: () => Promise<void>;
}

const initialBackendState: BackendState = {
  status: "starting",
  apiBaseUrl: null,
  message: "Connecting to local analysis service..."
};

export function useSystemStatus(): SystemStatus {
  const [backend, setBackend] = useState<BackendState>(initialBackendState);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refreshForState = useCallback(async (state: BackendState) => {
    setBackend(state);
    if (state.status !== "ready" || !state.apiBaseUrl) {
      setLoading(state.status === "starting");
      setError(state.status === "error" ? state.message : null);
      setHealth(null);
      setReadiness(null);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const data = await loadSystemData(state.apiBaseUrl);
      setHealth(data.health);
      setReadiness(data.readiness);
    } catch (loadError) {
      setHealth(null);
      setReadiness(null);
      setError(
        loadError instanceof Error
          ? loadError.message
          : "System status could not be loaded."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  const refresh = useCallback(async () => {
    const state = await window.apkAnalysis.getBackendState();
    await refreshForState(state);
  }, [refreshForState]);

  const restart = useCallback(async () => {
    setLoading(true);
    setError(null);
    const state = await window.apkAnalysis.restartBackend();
    await refreshForState(state);
  }, [refreshForState]);

  useEffect(() => {
    void refresh();
    const unsubscribe = window.apkAnalysis.onBackendStateChange((state) => {
      void refreshForState(state);
    });
    return unsubscribe;
  }, [refresh, refreshForState]);

  return {
    backend,
    health,
    readiness,
    loading,
    error,
    refresh,
    restart
  };
}
