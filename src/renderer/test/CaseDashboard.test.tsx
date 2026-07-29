import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CaseDashboard } from "../src/components/CaseDashboard";
import { useCases } from "../src/hooks/useCases";
import type { CaseSummary } from "../src/types";

vi.mock("../src/hooks/useCases", () => ({
  useCases: vi.fn()
}));

const emptyState = {
  items: [],
  total: 0,
  counts: { active: 0, in_progress: 0, needs_review: 0, archived: 0 },
  sandboxState: "not_checked" as const,
  sandboxInstallationEnabled: false,
  loading: false,
  error: null,
  reload: vi.fn(),
  archive: vi.fn()
};

const realCase: CaseSummary = {
  id: "case-1",
  case_number: "CYBER-2026-001",
  title: "Messaging fraud inquiry",
  officer_name: "Officer Rao",
  agency_unit: "Cyber Crime Unit",
  case_status: "active",
  created_at: "2026-07-29T04:00:00Z",
  updated_at: "2026-07-29T05:00:00Z",
  archived_at: null,
  sample_count: 1,
  primary_apk_filename: "courier-update.apk",
  primary_sha256: "a".repeat(64),
  static_status: "completed",
  dynamic_status: "not_started",
  report_status: "available",
  overall_analysis_status: "completed",
  evidence_status: "available"
};

describe("CaseDashboard", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(useCases).mockReturnValue(emptyState);
  });

  it("shows a genuine first-use state without sample rows", () => {
    render(
      <CaseDashboard
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        onOpenCase={vi.fn()}
        onCreateCase={vi.fn()}
        onOpenSandbox={vi.fn()}
      />
    );

    expect(screen.getByRole("heading", { name: "No cases yet" })).toBeVisible();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getAllByText("0")).toHaveLength(4);
  });

  it("distinguishes filtered emptiness from first use", () => {
    render(
      <CaseDashboard
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        onOpenCase={vi.fn()}
        onCreateCase={vi.fn()}
        onOpenSandbox={vi.fn()}
      />
    );

    fireEvent.change(screen.getByRole("searchbox"), {
      target: { value: "missing case" }
    });

    expect(
      screen.getByRole("heading", { name: "No cases match these filters" })
    ).toBeVisible();
  });

  it("opens a persisted case and confirms archiving", async () => {
    const openCase = vi.fn();
    const archive = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useCases).mockReturnValue({
      ...emptyState,
      items: [realCase],
      total: 1,
      counts: { active: 1, in_progress: 0, needs_review: 0, archived: 0 },
      archive
    });

    render(
      <CaseDashboard
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        onOpenCase={openCase}
        onCreateCase={vi.fn()}
        onOpenSandbox={vi.fn()}
      />
    );

    expect(screen.getByText("CYBER-2026-001")).toBeVisible();
    expect(screen.getByText("courier-update.apk")).toBeVisible();
    expect(screen.getAllByText("Completed").length).toBeGreaterThan(0);

    fireEvent.click(screen.getByText("CYBER-2026-001"));
    expect(openCase).toHaveBeenCalledWith("case-1");

    fireEvent.click(
      screen.getByRole("button", { name: "Archive CYBER-2026-001" })
    );
    expect(
      screen.getByRole("heading", { name: "Archive this case?" })
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Archive case" }));

    await waitFor(() => expect(archive).toHaveBeenCalledWith("case-1", true));
  });
});
