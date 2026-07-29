import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { UnavailableFeature } from "../src/components/UnavailableFeature";

describe("UnavailableFeature", () => {
  it("shows the owning phase and can return to the overview", () => {
    const onBack = vi.fn();

    render(
      <UnavailableFeature
        feature={{
          id: "cases",
          label: "Cases",
          route: "/cases",
          phase: 2,
          phaseName: "Case Dashboard",
          available: false
        }}
        onBack={onBack}
      />
    );

    expect(
      screen.getByText("To be built in Phase 02: Case Dashboard.")
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "System overview" })
    );
    expect(onBack).toHaveBeenCalledOnce();
  });
});
