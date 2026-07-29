import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  cancelDynamicRun,
  loadDynamicWorkspace,
  startDynamicRun
} from "../src/api";
import { DynamicRunsWorkspace } from "../src/components/DynamicRunsWorkspace";
import type { DynamicRun, DynamicWorkspace } from "../src/types";

vi.mock("../src/api", () => ({
  loadDynamicWorkspace: vi.fn(),
  startDynamicRun: vi.fn(),
  cancelDynamicRun: vi.fn()
}));

const timestamp = "2026-07-29T12:00:00Z";

const completedRun: DynamicRun = {
  id: "run-1",
  sample_id: "sample-1",
  status: "completed",
  progress: 100,
  message: "Dynamic evidence collection completed.",
  error_code: null,
  error_message: null,
  package_name: "org.example.fixture",
  launcher_activity: "org.example.fixture.MainActivity",
  run_timeout_seconds: 90,
  artifact_limit_bytes: 536870912,
  cleanup_status: "restored",
  environment: { sandbox_profile: "OfficerSandbox" },
  summary: { event_count: 1 },
  created_at: timestamp,
  started_at: timestamp,
  completed_at: timestamp,
  collectors: [
    {
      name: "network_pcap",
      status: "completed",
      detail: "Captured one destination.",
      started_at: timestamp,
      completed_at: timestamp
    }
  ],
  events: [
    {
      id: "event-1",
      event_type: "dns_query",
      category: "network",
      source: "network_pcap",
      confidence: "high",
      claim_label: "Observed in sandbox",
      detail: { query: "fixture.example.org" },
      observed_at: timestamp
    }
  ],
  artifacts: [
    {
      id: "artifact-1",
      artifact_type: "network_capture",
      filename: "traffic.pcap",
      local_path: "C:/evidence/traffic.pcap",
      mime_type: "application/vnd.tcpdump.pcap",
      sha256: "a".repeat(64),
      file_size: 2048,
      claim_label: "Observed in sandbox",
      created_at: timestamp
    }
  ]
};

function workspace(
  installationEnabled: boolean,
  runs: DynamicRun[] = []
): DynamicWorkspace {
  return {
    sandbox_state: installationEnabled ? "ready" : "blocked",
    installation_enabled: installationEnabled,
    samples: [
      {
        sample_id: "sample-1",
        case_id: "case-1",
        case_number: "DYN-001",
        case_title: "Dynamic fixture",
        apk_filename: "fixture.apk",
        sha256: "b".repeat(64),
        static_status: "completed",
        dynamic_status: runs.length ? "completed" : "not_started",
        runs
      }
    ],
    summary: {
      sample_count: 1,
      run_count: runs.length,
      active_count: runs.some((run) =>
        ["queued", "preparing", "running", "collecting"].includes(run.status)
      )
        ? 1
        : 0,
      observed_event_count: runs.reduce(
        (total, run) => total + run.events.length,
        0
      )
    }
  };
}

function renderPage() {
  return render(
    <DynamicRunsWorkspace
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialSampleId="sample-1"
      onOpenReadiness={vi.fn()}
      onOpenGuided={vi.fn()}
      onSelectSample={vi.fn()}
    />
  );
}

describe("DynamicRunsWorkspace", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("keeps execution blocked and shows an honest empty run state", async () => {
    vi.mocked(loadDynamicWorkspace).mockResolvedValue(workspace(false));
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Execution blocked" })
    ).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "No automated runs" })
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Start automated run" })
    ).toBeDisabled();
  });

  it("shows only preserved observations, artifacts, hashes, and cleanup state", async () => {
    vi.mocked(loadDynamicWorkspace).mockResolvedValue(
      workspace(true, [completedRun])
    );
    renderPage();

    expect(await screen.findByText(/fixture\.example\.org/)).toBeVisible();
    expect(screen.getByText("traffic.pcap")).toBeVisible();
    expect(screen.getByTitle("a".repeat(64))).toBeVisible();
    expect(screen.getByText("restored")).toBeVisible();
    expect(screen.getByText("Observed in sandbox")).toBeVisible();
  });

  it("starts a ready sample and refreshes the persisted workspace", async () => {
    vi.mocked(loadDynamicWorkspace)
      .mockResolvedValueOnce(workspace(true))
      .mockResolvedValue(workspace(true, [completedRun]));
    vi.mocked(startDynamicRun).mockResolvedValue(completedRun);
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: "Start automated run" })
    );
    await waitFor(() =>
      expect(startDynamicRun).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "sample-1"
      )
    );
    expect(await screen.findByText(/fixture\.example\.org/)).toBeVisible();
    expect(cancelDynamicRun).not.toHaveBeenCalled();
  });
});
