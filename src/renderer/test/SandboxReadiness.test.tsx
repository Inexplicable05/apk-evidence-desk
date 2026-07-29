import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  cancelSandboxReset,
  loadSandboxWorkspace,
  runSandboxChecks,
  selectSandboxProfile,
  verifySandboxReset
} from "../src/api";
import { SandboxReadiness } from "../src/components/SandboxReadiness";
import type { SandboxCheck, SandboxWorkspace } from "../src/types";

vi.mock("../src/api", () => ({
  loadSandboxWorkspace: vi.fn(),
  runSandboxChecks: vi.fn(),
  selectSandboxProfile: vi.fn(),
  verifySandboxReset: vi.fn(),
  getSandboxResetJob: vi.fn(),
  cancelSandboxReset: vi.fn()
}));

const checkedAt = "2026-07-29T12:00:00Z";
const completedResetJob = {
  id: "reset-1",
  status: "completed" as const,
  progress: 100,
  message: "Clean reset verification completed.",
  error_message: null,
  created_at: checkedAt,
  completed_at: checkedAt
};

function check(
  key: string,
  category: SandboxCheck["category"],
  status: SandboxCheck["status"],
  label: string,
  repairGuidance: string | null = null
): SandboxCheck {
  return {
    key,
    category,
    label,
    status,
    detail: `${label} detail`,
    repair_guidance: repairGuidance,
    detected_value: null,
    checked_at: checkedAt
  };
}

const blockedWorkspace: SandboxWorkspace = {
  state: "blocked",
  installation_enabled: false,
  last_checked_at: checkedAt,
  host: {
    platform: "Windows 11",
    physical_memory_bytes: 16 * 1024 ** 3,
    free_disk_bytes: 40 * 1024 ** 3
  },
  tool_versions: {
    adb: null,
    emulator: null,
    avdmanager: null
  },
  checks: [
    check("host-os", "host", "passed", "Supported host"),
    check("host-ram", "host", "passed", "Available memory capacity"),
    check("host-disk", "host", "passed", "Sandbox disk capacity"),
    check(
      "android-sdk",
      "tools",
      "blocked",
      "Android SDK",
      "Install Android Studio and the Android SDK."
    ),
    check(
      "network-isolation",
      "isolation",
      "not_checked",
      "Host and private network isolation",
      "Install Android Emulator, then run the checks again."
    )
  ],
  profiles: [],
  selected_profile: null,
  summary: {
    passed: 3,
    warning: 0,
    blocked: 1,
    not_checked: 1
  }
};

const candidate = {
  avd_name: "OfficerSandbox",
  config_path: "C:/Users/officer/.android/avd/OfficerSandbox/config.ini",
  system_image: "system-images/android-35/google_apis/x86_64/",
  android_api: "35",
  android_version: "35",
  architecture: "x86_64",
  play_store_enabled: false
};

const readyWorkspace: SandboxWorkspace = {
  ...blockedWorkspace,
  state: "ready",
  installation_enabled: true,
  profiles: [candidate],
  selected_profile: {
    ...candidate,
    id: "profile-1",
    selected: true,
    approved_at: checkedAt,
    clean_snapshot_name: "apk-evidence-clean",
    clean_snapshot_verified_at: checkedAt
  },
  checks: [
    check("host-os", "host", "passed", "Supported host"),
    check("host-ram", "host", "passed", "Available memory capacity"),
    check("host-disk", "host", "passed", "Sandbox disk capacity"),
    check("android-sdk", "tools", "passed", "Android SDK"),
    check("adb-tool", "tools", "passed", "ADB"),
    check("emulator-tool", "tools", "passed", "Android Emulator"),
    check("avdmanager-tool", "tools", "passed", "AVD Manager"),
    check("virtualization", "host", "passed", "Hardware virtualization"),
    check(
      "approved-profile",
      "profile",
      "passed",
      "Approved disposable profile"
    ),
    check(
      "disposable-image",
      "profile",
      "passed",
      "Account-safe system image"
    ),
    check("stale-locks", "profile", "passed", "Emulator lock state"),
    check(
      "network-isolation",
      "isolation",
      "passed",
      "Host and private network isolation"
    ),
    check(
      "account-hygiene",
      "reset",
      "passed",
      "No personal or police accounts"
    ),
    check(
      "third-party-apps",
      "reset",
      "passed",
      "No retained third-party apps"
    ),
    check("clean-reset", "reset", "passed", "Clean snapshot restore")
  ],
  summary: {
    passed: 15,
    warning: 0,
    blocked: 0,
    not_checked: 0
  }
};

function renderPage() {
  return render(
    <SandboxReadiness
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      onOpenRuns={vi.fn()}
      onOpenGuided={vi.fn()}
    />
  );
}

describe("SandboxReadiness", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("shows real blockers and repair guidance while installation stays locked", async () => {
    vi.mocked(loadSandboxWorkspace).mockResolvedValue(blockedWorkspace);
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Installation locked" })
    ).toBeVisible();
    expect(
      screen.getByText("Install Android Studio and the Android SDK.")
    ).toBeVisible();
    expect(
      screen.getByText("No Android emulator profiles detected")
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Verify clean reset" })
    ).toBeDisabled();
  });

  it("runs detection automatically when no readiness record exists", async () => {
    vi.mocked(loadSandboxWorkspace).mockResolvedValue({
      ...blockedWorkspace,
      state: "not_checked",
      last_checked_at: null,
      checks: [],
      summary: { passed: 0, warning: 0, blocked: 0, not_checked: 0 }
    });
    vi.mocked(runSandboxChecks).mockResolvedValue(blockedWorkspace);
    renderPage();

    await waitFor(() =>
      expect(runSandboxChecks).toHaveBeenCalledWith(
        "http://127.0.0.1:8000"
      )
    );
    expect(
      await screen.findByRole("heading", { name: "Installation locked" })
    ).toBeVisible();
  });

  it("approves only a detected emulator profile", async () => {
    const selectable = {
      ...blockedWorkspace,
      profiles: [candidate]
    };
    vi.mocked(loadSandboxWorkspace).mockResolvedValue(selectable);
    vi.mocked(selectSandboxProfile).mockResolvedValue({
      ...selectable,
      selected_profile: readyWorkspace.selected_profile
    });
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() =>
      expect(selectSandboxProfile).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "OfficerSandbox"
      )
    );
    expect(await screen.findByText("Approved")).toBeVisible();
  });

  it("shows the clean profile and unlocked safety gate only when all checks pass", async () => {
    vi.mocked(loadSandboxWorkspace).mockResolvedValue(readyWorkspace);
    vi.mocked(verifySandboxReset).mockResolvedValue(completedResetJob);
    vi.mocked(runSandboxChecks).mockResolvedValue(readyWorkspace);
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Sandbox ready" })
    ).toBeVisible();
    expect(screen.getByText("apk-evidence-clean")).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Verify clean reset" })
    ).toBeEnabled();

    fireEvent.click(
      screen.getByRole("button", { name: "Verify clean reset" })
    );
    await waitFor(() =>
      expect(verifySandboxReset).toHaveBeenCalledWith(
        "http://127.0.0.1:8000"
      )
    );
  });

  it("allows a long-running reset verification to be cancelled", async () => {
    vi.mocked(loadSandboxWorkspace).mockResolvedValue(readyWorkspace);
    vi.mocked(verifySandboxReset).mockResolvedValue({
      ...completedResetJob,
      status: "running",
      progress: 50,
      message: "Checking accounts.",
      completed_at: null
    });
    vi.mocked(cancelSandboxReset).mockResolvedValue({
      ...completedResetJob,
      status: "cancelled",
      progress: 60,
      message: "Cancellation requested."
    });
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: "Verify clean reset" })
    );
    expect(
      await screen.findByRole("button", { name: "Cancel verification" })
    ).toBeVisible();
    fireEvent.click(
      screen.getByRole("button", { name: "Cancel verification" })
    );
    await waitFor(() =>
      expect(cancelSandboxReset).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "reset-1"
      )
    );
  });
});
