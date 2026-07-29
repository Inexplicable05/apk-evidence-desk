import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  generateCaseReport,
  loadReportWorkspace
} from "../src/api";
import { ReportsWorkspace } from "../src/components/ReportsWorkspace";
import type {
  ReportVersion,
  ReportWorkspace
} from "../src/types";

vi.mock("../src/api", () => ({
  loadReportWorkspace: vi.fn(),
  generateCaseReport: vi.fn()
}));

const report: ReportVersion = {
  id: "report-1",
  case_id: "case-1",
  version: 1,
  status: "completed",
  availability: "available",
  snapshot_schema_version: "1.0.0",
  source_fingerprint: "a".repeat(64),
  snapshot_sha256: "b".repeat(64),
  package_sha256: "c".repeat(64),
  generated_by: "Officer Rao",
  error_message: null,
  generated_at: "2026-07-29T10:00:00Z",
  completed_at: "2026-07-29T10:00:02Z",
  sample_ids: ["sample-1"],
  files: [
    {
      id: "file-pdf",
      file_type: "officer_pdf",
      filename: "officer_report.pdf",
      local_path: "C:/evidence/reports/officer_report.pdf",
      mime_type: "application/pdf",
      sha256: "d".repeat(64),
      file_size: 4096
    },
    {
      id: "file-package",
      file_type: "evidence_package_zip",
      filename: "evidence_package.zip",
      local_path: "C:/evidence/reports/evidence_package.zip",
      mime_type: "application/zip",
      sha256: "e".repeat(64),
      file_size: 8192
    }
  ]
};

const workspace: ReportWorkspace = {
  summary: {
    case_count: 1,
    report_version_count: 1,
    outdated_count: 0,
    ready_case_count: 1
  },
  cases: [
    {
      case_id: "case-1",
      case_number: "CYBER-2026-001",
      case_title: "Evidence app inquiry",
      case_status: "active",
      officer_name: "Officer Rao",
      evidence_available: true,
      samples: [
        {
          sample_id: "sample-1",
          apk_filename: "evidence.apk",
          sha256: "f".repeat(64),
          static_status: "partial",
          dynamic_status: "not_started",
          report_status: "available"
        }
      ],
      reports: [report]
    }
  ]
};

const emptyVersionWorkspace: ReportWorkspace = {
  ...workspace,
  summary: {
    ...workspace.summary,
    report_version_count: 0
  },
  cases: workspace.cases.map((item) => ({ ...item, reports: [] }))
};

const openReportFile = vi.fn();
const showReportFile = vi.fn();

function renderPage() {
  return render(
    <ReportsWorkspace
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialCaseId={null}
      onCreateCase={vi.fn()}
      onOpenCase={vi.fn()}
      onSelectCase={vi.fn()}
    />
  );
}

describe("ReportsWorkspace", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    Object.defineProperty(window, "apkAnalysis", {
      configurable: true,
      value: {
        openReportFile,
        showReportFile
      }
    });
  });

  it("shows a real empty state without report previews", async () => {
    vi.mocked(loadReportWorkspace).mockResolvedValue({
      cases: [],
      summary: {
        case_count: 0,
        report_version_count: 0,
        outdated_count: 0,
        ready_case_count: 0
      }
    });
    renderPage();

    expect(
      await screen.findByRole("heading", {
        name: "No case evidence available"
      })
    ).toBeVisible();
    expect(screen.queryByText("Officer PDF")).not.toBeInTheDocument();
  });

  it("shows immutable files and their verification hashes", async () => {
    vi.mocked(loadReportWorkspace).mockResolvedValue(workspace);
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Version 1" })
    ).toBeVisible();
    expect(screen.getByText("Officer PDF")).toBeVisible();
    expect(screen.getByText("Evidence package")).toBeVisible();
    expect(screen.getByText("Snapshot SHA-256")).toBeVisible();
    expect(screen.getByText("Immutable issued version")).toBeVisible();

    fireEvent.click(
      screen.getByRole("button", { name: "Open Officer PDF" })
    );
    await waitFor(() =>
      expect(openReportFile).toHaveBeenCalledWith(
        "C:/evidence/reports/officer_report.pdf"
      )
    );
  });

  it("generates a report from the selected APK scope", async () => {
    vi.mocked(loadReportWorkspace)
      .mockResolvedValueOnce(emptyVersionWorkspace)
      .mockResolvedValueOnce(workspace);
    vi.mocked(generateCaseReport).mockResolvedValue(report);
    renderPage();

    expect(
      await screen.findByText("Generate a new version")
    ).toBeVisible();
    await waitFor(() =>
      expect(
        screen.getByRole("checkbox", { name: /evidence.apk/ })
      ).toBeChecked()
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Generate report" })
    );

    await waitFor(() =>
      expect(generateCaseReport).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "case-1",
        ["sample-1"]
      )
    );
    expect(
      await screen.findByRole("heading", { name: "Version 1" })
    ).toBeVisible();
  });

  it("explains an outdated issued version without removing it", async () => {
    vi.mocked(loadReportWorkspace).mockResolvedValue({
      ...workspace,
      summary: { ...workspace.summary, outdated_count: 1 },
      cases: workspace.cases.map((caseItem) => ({
        ...caseItem,
        reports: [{ ...report, availability: "outdated" }]
      }))
    });
    renderPage();

    expect(
      await screen.findByText(
        "Evidence or review data changed after issuance"
      )
    ).toBeVisible();
    expect(screen.getByText("Officer PDF")).toBeVisible();
  });
});
