import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadGuidedWorkspace,
  sendGuidedAction,
  startGuidedSession
} from "../src/api";
import { GuidedSessionWorkspace } from "../src/components/GuidedSessionWorkspace";
import type { GuidedSession, GuidedWorkspace } from "../src/types";

vi.mock("../src/api", () => ({
  loadGuidedWorkspace: vi.fn(),
  sendGuidedAction: vi.fn(),
  startGuidedSession: vi.fn()
}));

const timestamp = "2026-07-29T12:00:00Z";

const session: GuidedSession = {
  id: "guided-1",
  sample_id: "sample-1",
  status: "active",
  progress: 45,
  message: "Guided interaction is active.",
  package_name: "org.example.fixture",
  launcher_activity: "org.example.fixture.MainActivity",
  session_timeout_seconds: 300,
  synthetic_profile: {
    label: "Synthetic test data only",
    values: {
      test_name: "Synthetic Test User",
      test_email: "officer-test@example.invalid",
      test_phone: "+1555010000",
      test_password: "SyntheticOnly0000",
      test_message: "Synthetic investigation test message"
    },
    contact: { name: "Synthetic Contact", phone: "+1555020000" },
    message: {
      from: "+1555020000",
      body: "Synthetic message for isolated APK testing"
    },
    file: {
      name: "SYNTHETIC_TEST_FILE.txt",
      content: "Synthetic test file."
    },
    location: {
      label: "Synthetic test location",
      latitude: 28.6139,
      longitude: 77.209
    }
  },
  consented_at: timestamp,
  cleanup_status: "pending",
  error_code: null,
  error_message: null,
  summary: null,
  frame_available: false,
  created_at: timestamp,
  started_at: timestamp,
  completed_at: null,
  actions: [],
  events: [],
  artifacts: [],
  bookmarks: []
};

function workspace(
  installationEnabled: boolean,
  sessions: GuidedSession[] = []
): GuidedWorkspace {
  return {
    sandbox_state: installationEnabled ? "ready" : "blocked",
    installation_enabled: installationEnabled,
    samples: [
      {
        sample_id: "sample-1",
        case_id: "case-1",
        case_number: "GUIDED-001",
        case_title: "Guided fixture",
        apk_filename: "fixture.apk",
        sha256: "a".repeat(64),
        static_status: "completed",
        dynamic_status: sessions.length ? "running" : "not_started",
        sessions
      }
    ],
    summary: {
      sample_count: 1,
      session_count: sessions.length,
      active_count: sessions.some((item) =>
        ["waiting", "starting", "active", "paused", "stopping"].includes(
          item.status
        )
      )
        ? 1
        : 0,
      action_count: sessions.reduce(
        (total, item) => total + item.actions.length,
        0
      ),
      bookmark_count: sessions.reduce(
        (total, item) => total + item.bookmarks.length,
        0
      )
    }
  };
}

function renderPage() {
  return render(
    <GuidedSessionWorkspace
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialSampleId="sample-1"
      onOpenReadiness={vi.fn()}
      onOpenAutomated={vi.fn()}
      onSelectSample={vi.fn()}
    />
  );
}

describe("GuidedSessionWorkspace", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("shows the real-data warning and keeps a blocked sandbox disabled", async () => {
    vi.mocked(loadGuidedWorkspace).mockResolvedValue(workspace(false));
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Guided execution blocked" })
    ).toBeVisible();
    expect(
      screen.getByRole("heading", {
        name: "Never enter real credentials or case data"
      })
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Start guided session" })
    ).toBeDisabled();
  });

  it("requires explicit synthetic-only consent before starting", async () => {
    vi.mocked(loadGuidedWorkspace).mockResolvedValue(workspace(true));
    vi.mocked(startGuidedSession).mockResolvedValue({
      ...session,
      status: "waiting",
      progress: 0
    });
    renderPage();

    const start = await screen.findByRole("button", {
      name: "Start guided session"
    });
    expect(start).toBeDisabled();
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I will use only the generated synthetic identity/
      })
    );
    expect(start).toBeEnabled();
    fireEvent.click(start);

    await waitFor(() =>
      expect(startGuidedSession).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "sample-1",
        true
      )
    );
  });

  it("offers allowlisted synthetic input and records the selected key", async () => {
    vi.mocked(loadGuidedWorkspace).mockResolvedValue(
      workspace(true, [session])
    );
    vi.mocked(sendGuidedAction).mockResolvedValue(session);
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: /Test email/ })
    );
    await waitFor(() =>
      expect(sendGuidedAction).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "guided-1",
        {
          action_type: "synthetic_text",
          synthetic_value_key: "test_email"
        }
      )
    );
    expect(
      screen.queryByPlaceholderText(/password/i)
    ).not.toBeInTheDocument();
    expect(screen.getByText("Waiting for the first sandbox frame...")).toBeVisible();
  });

  it("shows preserved action origin, artifact hash, and cleanup result", async () => {
    const completed: GuidedSession = {
      ...session,
      status: "stopped",
      progress: 100,
      cleanup_status: "restored",
      completed_at: timestamp,
      actions: [
        {
          id: "action-1",
          action_type: "synthetic_text",
          detail: { source: "generated_synthetic_profile" },
          synthetic_value_key: "test_email",
          result_status: "completed",
          result_detail: "Synthetic guided action completed.",
          occurred_at: timestamp,
          completed_at: timestamp
        }
      ],
      artifacts: [
        {
          id: "artifact-1",
          artifact_type: "bookmark_screenshot",
          filename: "permission.png",
          local_path: "C:/evidence/permission.png",
          mime_type: "image/png",
          sha256: "b".repeat(64),
          file_size: 1024,
          claim_label: "Observed in guided sandbox",
          created_at: timestamp
        }
      ]
    };
    vi.mocked(loadGuidedWorkspace).mockResolvedValue(
      workspace(true, [completed])
    );
    renderPage();

    expect(await screen.findByText("Generated Test email")).toBeVisible();
    expect(screen.getByText("permission.png")).toBeVisible();
    expect(screen.getByTitle("b".repeat(64))).toBeVisible();
    expect(screen.getByText("restored")).toBeVisible();
  });
});
