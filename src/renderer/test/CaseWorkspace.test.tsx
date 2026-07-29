import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CaseWorkspace } from "../src/components/CaseWorkspace";
import { useCaseDetail } from "../src/hooks/useCases";

vi.mock("../src/hooks/useCases", () => ({
  useCaseDetail: vi.fn()
}));

describe("CaseWorkspace", () => {
  it("shows persisted metadata and an honest no-APK state", () => {
    vi.mocked(useCaseDetail).mockReturnValue({
      caseDetail: {
        id: "case-1",
        case_number: "CYBER-2026-001",
        title: "Messaging fraud inquiry",
        officer_name: "Officer Rao",
        agency_unit: "Cyber Crime Unit",
        case_status: "active",
        created_at: "2026-07-29T04:00:00Z",
        updated_at: "2026-07-29T05:00:00Z",
        archived_at: null,
        sample_count: 0,
        primary_apk_filename: null,
        primary_sha256: null,
        static_status: "not_started",
        dynamic_status: "not_started",
        report_status: "not_available",
        overall_analysis_status: "not_started",
        evidence_status: "not_created",
        samples: []
      },
      loading: false,
      error: null,
      reload: vi.fn(),
      archive: vi.fn()
    });

    render(
      <CaseWorkspace
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        caseId="case-1"
        onBack={vi.fn()}
        onAnalyzeSample={vi.fn()}
        onReviewFindings={vi.fn()}
        onReviewIndicators={vi.fn()}
        onOpenReports={vi.fn()}
        onOpenDynamic={vi.fn()}
        onOpenGuided={vi.fn()}
        onOpenGraph={vi.fn()}
      />
    );

    expect(
      screen.getByRole("heading", { name: "Messaging fraud inquiry" })
    ).toBeVisible();
    expect(screen.getByText("CYBER-2026-001")).toBeVisible();
    expect(
      screen.getByText("No APK evidence is associated with this case.")
    ).toBeVisible();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});
