import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { startIntake } from "../src/api";
import { CaseIntake } from "../src/components/CaseIntake";

vi.mock("../src/api", () => ({
  startIntake: vi.fn(),
  getIntake: vi.fn(),
  cancelIntake: vi.fn()
}));

const selectApk = vi.fn();
const selectSupportingEvidence = vi.fn();

describe("CaseIntake", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(window, "apkAnalysis", {
      configurable: true,
      value: {
        selectApk,
        selectSupportingEvidence
      }
    });
  });

  it("requires an APK before creating an intake", async () => {
    render(
      <CaseIntake
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        onCancel={vi.fn()}
        onCompleted={vi.fn()}
      />
    );

    fireEvent.change(screen.getByLabelText("Case number"), {
      target: { value: "CYBER-2026-001" }
    });
    fireEvent.change(screen.getByLabelText("Case title"), {
      target: { value: "Suspicious APK" }
    });
    fireEvent.change(screen.getByLabelText("Collecting officer"), {
      target: { value: "Officer Rao" }
    });
    fireEvent.change(
      screen.getByLabelText("APK source and collection method"),
      { target: { value: "Sealed USB item 14" } }
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Preserve evidence" })
    );

    expect(
      await screen.findByText(
        "Select the APK evidence file before starting intake."
      )
    ).toBeVisible();
    expect(startIntake).not.toHaveBeenCalled();
  });

  it("selects a native file and submits real case metadata", async () => {
    selectApk.mockResolvedValue({
      path: "C:\\evidence\\sample.apk",
      name: "sample.apk",
      size: 4096
    });
    vi.mocked(startIntake).mockResolvedValue({
      id: "job-1",
      status: "completed",
      progress: 100,
      message: "APK evidence was preserved.",
      error_code: null,
      existing_case_id: null,
      result: {
        case_id: "case-1",
        sample_id: "sample-1",
        case_number: "CYBER-2026-001",
        sha256: "a".repeat(64)
      }
    });

    render(
      <CaseIntake
        apiBaseUrl="http://127.0.0.1:8000"
        serviceError={null}
        onCancel={vi.fn()}
        onCompleted={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: "Select APK" }));
    expect(await screen.findByText("sample.apk")).toBeVisible();
    fireEvent.change(screen.getByLabelText("Case number"), {
      target: { value: "CYBER-2026-001" }
    });
    fireEvent.change(screen.getByLabelText("Case title"), {
      target: { value: "Suspicious APK" }
    });
    fireEvent.change(screen.getByLabelText("Collecting officer"), {
      target: { value: "Officer Rao" }
    });
    fireEvent.change(
      screen.getByLabelText("APK source and collection method"),
      { target: { value: "Sealed USB item 14" } }
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Preserve evidence" })
    );

    await waitFor(() =>
      expect(startIntake).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        expect.objectContaining({
          case_number: "CYBER-2026-001",
          officer_name: "Officer Rao",
          apk_path: "C:\\evidence\\sample.apk"
        })
      )
    );
    expect(
      await screen.findByRole("heading", {
        name: "Case CYBER-2026-001 is ready"
      })
    ).toBeVisible();
  });
});
