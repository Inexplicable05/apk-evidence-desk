import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadIndicatorWorkspace,
  saveIndicatorReview
} from "../src/api";
import { IndicatorsWorkspace } from "../src/components/IndicatorsWorkspace";
import type { IndicatorWorkspace } from "../src/types";

vi.mock("../src/api", () => ({
  loadIndicatorWorkspace: vi.fn(),
  saveIndicatorReview: vi.fn()
}));

const workspace: IndicatorWorkspace = {
  summary: {
    indicator_count: 2,
    needs_review_count: 2,
    correlated_count: 1,
    flagged_count: 1
  },
  samples: [
    {
      sample_id: "sample-1",
      case_id: "case-1",
      case_number: "CYBER-2026-001",
      case_title: "Evidence app inquiry",
      case_status: "active",
      apk_filename: "evidence.apk",
      indicator_count: 2
    },
    {
      sample_id: "sample-2",
      case_id: "case-2",
      case_number: "CYBER-2026-002",
      case_title: "Related complaint",
      case_status: "active",
      apk_filename: "related.apk",
      indicator_count: 1
    }
  ],
  indicators: [
    {
      id: "ioc-domain",
      indicator_type: "domain",
      display_value: "command.example.org",
      sensitive: false,
      value_fingerprint: null,
      lead_category: "infrastructure",
      validation_status: "valid",
      confidence: "high",
      first_observed_at: "2026-07-29T10:00:00Z",
      last_observed_at: "2026-07-29T10:30:00Z",
      sample_count: 2,
      case_count: 2,
      external_identity_status: "requires_legal_process",
      attribution_statement:
        "This value is technically associated with APK evidence. It does not identify who operated the infrastructure.",
      reviews: [],
      observations: [
        {
          id: "obs-1",
          evidence_id: "evidence-domain-1",
          sample_id: "sample-1",
          case_id: "case-1",
          case_number: "CYBER-2026-001",
          case_title: "Evidence app inquiry",
          case_status: "active",
          apk_filename: "evidence.apk",
          job_id: "job-1",
          source_artifact_id: "artifact-1",
          artifact_type: "advanced_source_index",
          artifact_sha256: "a".repeat(64),
          claim_label: "Found in APK",
          tool_name: "Androguard",
          tool_version: "4.1.4",
          source_paths: ["classes.dex"],
          occurrence_count: 2,
          observed_at: "2026-07-29T10:00:00Z",
          related_findings: [
            {
              id: "finding-1",
              sample_id: "sample-1",
              title: "Network addresses are embedded in the app",
              severity: "low"
            }
          ]
        },
        {
          id: "obs-2",
          evidence_id: "evidence-domain-2",
          sample_id: "sample-2",
          case_id: "case-2",
          case_number: "CYBER-2026-002",
          case_title: "Related complaint",
          case_status: "active",
          apk_filename: "related.apk",
          job_id: "job-2",
          source_artifact_id: "artifact-2",
          artifact_type: "advanced_source_index",
          artifact_sha256: "b".repeat(64),
          claim_label: "Found in APK",
          tool_name: "Androguard",
          tool_version: "4.1.4",
          source_paths: ["res/values/strings.xml"],
          occurrence_count: 1,
          observed_at: "2026-07-29T10:30:00Z",
          related_findings: []
        }
      ]
    },
    {
      id: "ioc-private",
      indicator_type: "ip_address",
      display_value: "192.168.1.10",
      sensitive: false,
      value_fingerprint: null,
      lead_category: "infrastructure",
      validation_status: "private",
      confidence: "low",
      first_observed_at: "2026-07-29T10:00:00Z",
      last_observed_at: "2026-07-29T10:00:00Z",
      sample_count: 1,
      case_count: 1,
      external_identity_status: "not_applicable",
      attribution_statement:
        "This value is technically associated with APK evidence.",
      reviews: [],
      observations: [
        {
          id: "obs-private",
          evidence_id: "evidence-private",
          sample_id: "sample-1",
          case_id: "case-1",
          case_number: "CYBER-2026-001",
          case_title: "Evidence app inquiry",
          case_status: "active",
          apk_filename: "evidence.apk",
          job_id: "job-1",
          source_artifact_id: "artifact-1",
          artifact_type: "advanced_source_index",
          artifact_sha256: "a".repeat(64),
          claim_label: "Found in APK",
          tool_name: "Androguard",
          tool_version: "4.1.4",
          source_paths: ["classes.dex"],
          occurrence_count: 1,
          observed_at: "2026-07-29T10:00:00Z",
          related_findings: []
        }
      ]
    }
  ]
};

function renderPage(initialSampleId: string | null = null) {
  return render(
    <IndicatorsWorkspace
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialSampleId={initialSampleId}
      onCreateCase={vi.fn()}
      onOpenCase={vi.fn()}
      onOpenFindings={vi.fn()}
      onOpenStatic={vi.fn()}
      onSelectSample={vi.fn()}
    />
  );
}

describe("IndicatorsWorkspace", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows a real empty state without fabricated records", async () => {
    vi.mocked(loadIndicatorWorkspace).mockResolvedValue({
      indicators: [],
      samples: [],
      summary: {
        indicator_count: 0,
        needs_review_count: 0,
        correlated_count: 0,
        flagged_count: 0
      }
    });
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "No extracted indicators" })
    ).toBeVisible();
    expect(screen.queryByText("command.example.org")).not.toBeInTheDocument();
  });

  it("shows correlation, source provenance, and attribution guardrails", async () => {
    vi.mocked(loadIndicatorWorkspace).mockResolvedValue(workspace);
    renderPage();

    expect(await screen.findByText("Cross-sample matches")).toBeVisible();
    expect(screen.getAllByText("command.example.org").length).toBeGreaterThan(0);
    expect(screen.getByText("Requires Legal Process")).toBeVisible();
    expect(screen.getByText("No external lookup performed")).toBeVisible();
    expect(screen.getByText("evidence-domain-1")).toBeVisible();
    expect(screen.getByText("evidence-domain-2")).toBeVisible();
    expect(
      screen.getByText("Network addresses are embedded in the app")
    ).toBeVisible();
  });

  it("filters the selected APK and private-network context", async () => {
    vi.mocked(loadIndicatorWorkspace).mockResolvedValue(workspace);
    renderPage("sample-1");

    expect(
      await screen.findByRole("heading", { name: "Technical leads" })
    ).toBeVisible();
    expect(screen.getAllByText("evidence.apk").length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText("Validation status"), {
      target: { value: "private" }
    });

    await waitFor(() =>
      expect(screen.getAllByText("192.168.1.10").length).toBeGreaterThan(0)
    );
    await waitFor(() =>
      expect(screen.queryByText("command.example.org")).not.toBeInTheDocument()
    );
  });

  it("saves a review only in the selected case context", async () => {
    vi.mocked(loadIndicatorWorkspace).mockResolvedValue(workspace);
    vi.mocked(saveIndicatorReview).mockResolvedValue({
      case_id: "case-1",
      case_number: "CYBER-2026-001",
      disposition: "relevant",
      note: "Matches infrastructure reported by the complainant.",
      reviewed_by: "Officer Rao",
      reviewed_at: "2026-07-29T11:00:00Z",
      updated_at: "2026-07-29T11:00:00Z"
    });
    renderPage("sample-1");

    fireEvent.change(await screen.findByLabelText("Disposition"), {
      target: { value: "relevant" }
    });
    fireEvent.change(
      screen.getByPlaceholderText(
        "Record relevance, verification needed, or lawful next step."
      ),
      {
        target: {
          value: "Matches infrastructure reported by the complainant."
        }
      }
    );
    fireEvent.click(screen.getByRole("button", { name: "Save review" }));

    await waitFor(() =>
      expect(saveIndicatorReview).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "ioc-domain",
        "case-1",
        "relevant",
        "Matches infrastructure reported by the complainant."
      )
    );
  });
});
