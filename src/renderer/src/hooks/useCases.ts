import { useCallback, useEffect, useMemo, useState } from "react";
import {
  loadCase,
  loadCases,
  recordCaseOpened,
  setCaseArchived
} from "../api";
import type {
  CaseDashboardCounts,
  CaseDetail,
  CaseListResponse,
  CaseStatus,
  CaseSummary,
  OverallAnalysisStatus
} from "../types";

const EMPTY_COUNTS: CaseDashboardCounts = {
  active: 0,
  in_progress: 0,
  needs_review: 0,
  archived: 0
};

export interface CaseFilters {
  query: string;
  caseStatus: CaseStatus | "all";
  analysisStatus: OverallAnalysisStatus | "all";
  page: number;
}

interface CasesState {
  items: CaseSummary[];
  total: number;
  counts: CaseDashboardCounts;
  sandboxState: "not_checked" | "ready" | "blocked" | "failed";
  sandboxInstallationEnabled: boolean;
  loading: boolean;
  error: string | null;
  reload: () => void;
  archive: (caseId: string, archived: boolean) => Promise<void>;
}

export function useCases(
  apiBaseUrl: string | null,
  filters: CaseFilters
): CasesState {
  const [data, setData] = useState<CaseListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [requestVersion, setRequestVersion] = useState(0);
  const stableFilters = useMemo(
    () => ({ ...filters }),
    [
      filters.query,
      filters.caseStatus,
      filters.analysisStatus,
      filters.page
    ]
  );

  useEffect(() => {
    if (!apiBaseUrl) {
      setLoading(true);
      return;
    }

    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setLoading(true);
      setError(null);
      void loadCases(apiBaseUrl, {
        ...stableFilters,
        pageSize: 50,
        signal: controller.signal
      })
        .then(setData)
        .catch((loadError) => {
          if (loadError instanceof DOMException && loadError.name === "AbortError") {
            return;
          }
          setError(
            loadError instanceof Error
              ? loadError.message
              : "Cases could not be loaded."
          );
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setLoading(false);
          }
        });
    }, stableFilters.query ? 250 : 0);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [apiBaseUrl, requestVersion, stableFilters]);

  const reload = useCallback(() => {
    setRequestVersion((version) => version + 1);
  }, []);

  const archive = useCallback(
    async (caseId: string, archived: boolean) => {
      if (!apiBaseUrl) {
        throw new Error("The local service is not ready.");
      }
      await setCaseArchived(apiBaseUrl, caseId, archived);
      reload();
    },
    [apiBaseUrl, reload]
  );

  return {
    items: data?.items ?? [],
    total: data?.total ?? 0,
    counts: data?.counts ?? EMPTY_COUNTS,
    sandboxState: data?.sandbox_state ?? "not_checked",
    sandboxInstallationEnabled:
      data?.sandbox_installation_enabled ?? false,
    loading,
    error,
    reload,
    archive
  };
}

interface CaseDetailState {
  caseDetail: CaseDetail | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
  archive: (archived: boolean) => Promise<void>;
}

export function useCaseDetail(
  apiBaseUrl: string | null,
  caseId: string
): CaseDetailState {
  const [caseDetail, setCaseDetail] = useState<CaseDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [requestVersion, setRequestVersion] = useState(0);

  useEffect(() => {
    if (!apiBaseUrl) {
      setLoading(true);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    void loadCase(apiBaseUrl, caseId, controller.signal)
      .then((detail) => {
        setCaseDetail(detail);
        void recordCaseOpened(apiBaseUrl, caseId);
      })
      .catch((loadError) => {
        if (loadError instanceof DOMException && loadError.name === "AbortError") {
          return;
        }
        setError(
          loadError instanceof Error
            ? loadError.message
            : "The case could not be loaded."
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [apiBaseUrl, caseId, requestVersion]);

  const reload = useCallback(() => {
    setRequestVersion((version) => version + 1);
  }, []);

  const archive = useCallback(
    async (archived: boolean) => {
      if (!apiBaseUrl) {
        throw new Error("The local service is not ready.");
      }
      const detail = await setCaseArchived(apiBaseUrl, caseId, archived);
      setCaseDetail(detail);
    },
    [apiBaseUrl, caseId]
  );

  return { caseDetail, loading, error, reload, archive };
}
