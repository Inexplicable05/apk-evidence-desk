import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadEvidenceGraph,
  saveGraphRelationshipReview
} from "../src/api";
import { EvidenceGraphWorkspace } from "../src/components/EvidenceGraphWorkspace";
import type { GraphWorkspace } from "../src/types";

vi.mock("@xyflow/react", () => ({
  ReactFlow: ({
    children,
    edges,
    onEdgeClick
  }: {
    children: ReactNode;
    edges: Array<{ id: string }>;
    onEdgeClick: (event: unknown, edge: { id: string }) => void;
  }) => (
    <div data-testid="graph-canvas">
      {edges.map((edge) => (
        <button
          type="button"
          key={edge.id}
          onClick={() => onEdgeClick({}, edge)}
        >
          Select {edge.id}
        </button>
      ))}
      {children}
    </div>
  ),
  Background: () => null,
  Controls: () => null,
  Handle: () => null,
  MiniMap: () => null,
  MarkerType: { ArrowClosed: "arrowclosed" },
  Position: { Left: "left", Right: "right" }
}));

vi.mock("../src/api", () => ({
  loadEvidenceGraph: vi.fn(),
  saveGraphRelationshipReview: vi.fn()
}));

const timestamp = "2026-07-30T06:00:00Z";

const workspace: GraphWorkspace = {
  generated_at: timestamp,
  nodes: [
    {
      id: "sample:sample-1",
      node_type: "sample",
      label: "fixture.apk",
      secondary_label: "GRAPH-001",
      redacted: false,
      metadata: {
        sample_id: "sample-1",
        case_id: "case-1",
        case_number: "GRAPH-001",
        route: "/static-analysis/sample-1"
      },
      first_observed_at: timestamp,
      last_observed_at: timestamp
    },
    {
      id: "indicator:ioc-1",
      node_type: "indicator",
      label: "[redacted secret]",
      secondary_label: "Secret",
      redacted: true,
      metadata: {
        indicator_id: "ioc-1",
        indicator_type: "secret",
        route: "/indicators"
      },
      first_observed_at: timestamp,
      last_observed_at: timestamp
    }
  ],
  relationships: [
    {
      id: "rel-1",
      source_node_id: "sample:sample-1",
      target_node_id: "indicator:ioc-1",
      relationship_type: "shared_secret",
      relationship_class: "inferred",
      confidence: "high",
      basis: "Exact sensitive-value fingerprint match",
      suppressed: false,
      suppression_reason: null,
      first_observed_at: timestamp,
      last_observed_at: timestamp,
      sources: [
        {
          id: "source-1",
          source_kind: "static_evidence",
          source_family: "static",
          source_record_id: "evidence-1",
          evidence_label: "Sensitive value fingerprint",
          artifact_id: "artifact-1",
          local_path: "C:/evidence/source.json",
          occurred_at: timestamp,
          detail: {
            case_id: "case-1",
            sample_id: "sample-1"
          }
        }
      ],
      reviews: []
    }
  ],
  cases: [
    {
      id: "case-1",
      case_number: "GRAPH-001",
      title: "Graph fixture",
      case_status: "active"
    }
  ],
  summary: {
    node_count: 2,
    relationship_count: 1,
    observed_count: 0,
    inferred_count: 1,
    suppressed_count: 2,
    redacted_node_count: 1
  },
  guardrail:
    "Correlation is an investigative lead, not proof of authorship or control."
};

function renderPage(initialCaseId: string | null = null) {
  return render(
    <EvidenceGraphWorkspace
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialCaseId={initialCaseId}
      onNavigate={vi.fn()}
      onSelectCase={vi.fn()}
    />
  );
}

describe("EvidenceGraphWorkspace", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("shows a real empty state when no relationships exist", async () => {
    vi.mocked(loadEvidenceGraph).mockResolvedValue({
      ...workspace,
      nodes: [],
      relationships: [],
      summary: {
        ...workspace.summary,
        node_count: 0,
        relationship_count: 0,
        inferred_count: 0,
        redacted_node_count: 0
      }
    });
    renderPage();

    expect(
      await screen.findByRole("heading", {
        name: "No relationships in this scope"
      })
    ).toBeVisible();
    expect(
      screen.getByText("Completed analysis evidence will appear here when available.")
    ).toBeVisible();
  });

  it("distinguishes inferred links and preserves redaction and provenance", async () => {
    vi.mocked(loadEvidenceGraph).mockResolvedValue(workspace);
    renderPage();

    expect(await screen.findByText("Inferred correlation")).toBeVisible();
    expect(
      screen.getByText("Exact sensitive-value fingerprint match")
    ).toBeVisible();
    expect(screen.getByText("evidence-1")).toBeVisible();
    expect(screen.getByText(/investigative lead, not proof/i)).toBeVisible();
    expect(screen.queryByText("actual-secret")).not.toBeInTheDocument();
    expect(
      screen.getAllByText("2", { selector: ".graph-summary strong" })
    ).toHaveLength(2);
  });

  it("sends case, source, confidence, and suppression filters", async () => {
    vi.mocked(loadEvidenceGraph).mockResolvedValue(workspace);
    renderPage();
    await screen.findByTestId("graph-canvas");

    fireEvent.change(screen.getByLabelText("Evidence source"), {
      target: { value: "dynamic" }
    });
    fireEvent.change(screen.getByLabelText("Confidence"), {
      target: { value: "high" }
    });
    fireEvent.click(screen.getByRole("checkbox", { name: /Suppressed/ }));

    await waitFor(() => {
      const latest = vi.mocked(loadEvidenceGraph).mock.calls.at(-1);
      expect(latest?.[1]).toMatchObject({
        source: "dynamic",
        confidence: "high",
        includeSuppressed: true
      });
    });
  });

  it("saves a case-scoped review without changing source evidence", async () => {
    vi.mocked(loadEvidenceGraph).mockResolvedValue(workspace);
    vi.mocked(saveGraphRelationshipReview).mockResolvedValue({
      case_id: "case-1",
      case_number: "GRAPH-001",
      disposition: "needs_expert",
      note: "Check provider records.",
      reviewed_by: "Officer Rao",
      reviewed_at: timestamp,
      updated_at: timestamp
    });
    renderPage("case-1");

    fireEvent.change(await screen.findByLabelText("Disposition"), {
      target: { value: "needs_expert" }
    });
    fireEvent.change(screen.getByLabelText("Review note"), {
      target: { value: "Check provider records." }
    });
    fireEvent.click(screen.getByRole("button", { name: "Save review" }));

    await waitFor(() =>
      expect(saveGraphRelationshipReview).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "rel-1",
        "case-1",
        "needs_expert",
        "Check provider records."
      )
    );
    expect(screen.getByText("evidence-1")).toBeVisible();
  });
});
