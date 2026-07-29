import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadFindingSamples,
  recalculateFindings,
  saveFindingReview
} from "../src/api";
import { FindingsReview } from "../src/components/FindingsReview";
import type {
  FindingSample,
  RiskSnapshot
} from "../src/types";

vi.mock("../src/api", () => ({
  loadFindingSamples: vi.fn(),
  recalculateFindings: vi.fn(),
  saveFindingReview: vi.fn()
}));

const source = {
  evidence_id: "evidence-1",
  display_name: "Read SMS",
  value_summary: "READ SMS",
  claim_label: "Requested by APK",
  tool_name: "Androguard",
  tool_version: "4.1.4",
  artifact_id: "artifact-1",
  artifact_type: "decoded_manifest",
  artifact_sha256: "b".repeat(64)
};

const snapshot: RiskSnapshot = {
  id: "snapshot-1",
  static_job_id: "job-1",
  rule_set_version: "1.0.0",
  evidence_fingerprint: "c".repeat(64),
  overall_risk: "high",
  risk_points: 98,
  coverage_status: "partial",
  coverage_note: "Signature integrity verification is partial.",
  explanation: [
    "Multiple severe findings from distinct categories support the high-risk result.",
    "Weighted total: 98 points from 2 grouped findings.",
    "Static capability receives 75% of base weight.",
    "Each rule contributes once."
  ],
  generated_at: "2026-07-29T10:00:00Z",
  findings: [
    {
      id: "finding-phone",
      rule_id: "high_risk_phone_access",
      category: "Phone Access Requested",
      title: "Sensitive phone access is requested",
      severity: "high",
      confidence: "high",
      analysis_type: "static",
      claim_status: "possible",
      why_it_matters: "The app asks for access to private phone data.",
      recommended_next_step: "Confirm access in a controlled dynamic run.",
      evidence_ids: ["evidence-1"],
      sources: [source],
      evidence_conflict: false,
      conflict_note: null,
      score_contribution: 45,
      review: {
        disposition: "unreviewed",
        note: null,
        reviewed_by: null,
        reviewed_at: null,
        updated_at: null
      }
    },
    {
      id: "finding-network",
      rule_id: "network_candidates",
      category: "Internet Connections Found in Code",
      title: "Network addresses are embedded in the app",
      severity: "low",
      confidence: "high",
      analysis_type: "static",
      claim_status: "possible",
      why_it_matters: "The address may provide an infrastructure lead.",
      recommended_next_step: "Confirm contact in an isolated network capture.",
      evidence_ids: ["evidence-2"],
      sources: [
        {
          ...source,
          evidence_id: "evidence-2",
          display_name: "Domain",
          value_summary: "command.example.test",
          claim_label: "Found in APK",
          artifact_type: "advanced_source_index"
        }
      ],
      evidence_conflict: false,
      conflict_note: null,
      score_contribution: 8,
      review: {
        disposition: "unreviewed",
        note: null,
        reviewed_by: null,
        reviewed_at: null,
        updated_at: null
      }
    }
  ]
};

const sample: FindingSample = {
  sample_id: "sample-1",
  case_id: "case-1",
  case_number: "CYBER-2026-001",
  case_title: "Evidence app inquiry",
  case_status: "active",
  apk_filename: "evidence.apk",
  sha256: "a".repeat(64),
  file_size: 4096,
  static_status: "partial",
  latest_job_status: "partial",
  snapshot_stale: false,
  snapshot
};

function renderPage() {
  return render(
    <FindingsReview
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialSampleId={null}
      onCreateCase={vi.fn()}
      onOpenCase={vi.fn()}
      onOpenStatic={vi.fn()}
      onSelectSample={vi.fn()}
    />
  );
}

describe("FindingsReview", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows a real empty state when no APK exists", async () => {
    vi.mocked(loadFindingSamples).mockResolvedValue({ samples: [] });
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "No APK evidence available" })
    ).toBeVisible();
    expect(screen.queryByText("evidence.apk")).not.toBeInTheDocument();
  });

  it("requires preserved static evidence before generating findings", async () => {
    vi.mocked(loadFindingSamples).mockResolvedValue({
      samples: [
        {
          ...sample,
          static_status: "not_started",
          latest_job_status: null,
          snapshot: null
        }
      ]
    });
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Static analysis is required" })
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Open static analysis" })
    ).toBeEnabled();
  });

  it("shows explainable static findings and filters real evidence", async () => {
    vi.mocked(loadFindingSamples).mockResolvedValue({ samples: [sample] });
    renderPage();

    expect(await screen.findByText("Explainable risk result")).toBeVisible();
    expect(screen.getByText("98 points")).toBeVisible();
    expect(screen.getByText("Version 1.0.0")).toBeVisible();
    expect(
      screen.getAllByText("Possible static capability").length
    ).toBeGreaterThan(0);
    expect(await screen.findByText("Requested by APK")).toBeVisible();
    expect(
      await screen.findByText(/60 base x 100% confidence/)
    ).toBeVisible();

    fireEvent.change(screen.getByPlaceholderText(
      "Title, evidence, tool, or next step"
    ), { target: { value: "network" } });

    expect(
      screen.getAllByText("Network addresses are embedded in the app")
    ).toHaveLength(2);
    expect(
      screen.queryByText("Sensitive phone access is requested")
    ).not.toBeInTheDocument();
    expect(screen.getByText("command.example.test")).toBeVisible();
  });

  it("records a case-officer disposition and note", async () => {
    vi.mocked(loadFindingSamples).mockResolvedValue({ samples: [sample] });
    vi.mocked(saveFindingReview).mockResolvedValue({
      disposition: "referred",
      note: "Referred to the cyber laboratory.",
      reviewed_by: "Officer Rao",
      reviewed_at: "2026-07-29T11:00:00Z",
      updated_at: "2026-07-29T11:00:00Z"
    });
    renderPage();

    fireEvent.change(await screen.findByLabelText("Disposition"), {
      target: { value: "referred" }
    });
    fireEvent.change(screen.getByPlaceholderText(
      "Record case relevance, limitations, or referral details"
    ), {
      target: { value: "Referred to the cyber laboratory." }
    });
    fireEvent.click(screen.getByRole("button", { name: "Save review" }));

    await waitFor(() =>
      expect(saveFindingReview).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "finding-phone",
        "referred",
        "Referred to the cyber laboratory."
      )
    );
    expect(await screen.findByText("Last recorded by Officer Rao")).toBeVisible();
  });

  it("recalculates from the selected evidence set", async () => {
    const recalculated = {
      ...snapshot,
      id: "snapshot-2",
      generated_at: "2026-07-29T12:00:00Z"
    };
    vi.mocked(loadFindingSamples).mockResolvedValue({ samples: [sample] });
    vi.mocked(recalculateFindings).mockResolvedValue(recalculated);
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Recalculate" }));

    await waitFor(() =>
      expect(recalculateFindings).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "sample-1"
      )
    );
  });
});
