import { describe, expect, it } from "vitest";
import {
  features,
  findFeature,
  graphCaseIdFromPath
} from "../src/featureRegistry";

describe("feature registry", () => {
  it("only exposes completed phase features", () => {
    const available = features.filter((feature) => feature.available);
    expect(available.map((feature) => feature.id)).toEqual([
      "overview",
      "cases",
      "new-case",
      "static-analysis",
      "findings",
      "indicators",
      "reports",
      "sandbox",
      "guided-run",
      "evidence-graph"
    ]);
  });

  it("maps every unavailable feature to a future phase", () => {
    for (const feature of features.filter((item) => !item.available)) {
      expect(feature.phase).toBeGreaterThan(1);
      expect(feature.phaseName.length).toBeGreaterThan(0);
    }
  });

  it("does not resolve unknown routes", () => {
    expect(findFeature("/not-a-real-route")).toBeUndefined();
  });

  it("routes a case workspace through the Cases feature", () => {
    expect(findFeature("/cases/case-123")?.id).toBe("cases");
  });

  it("routes a selected sample through Static Analysis", () => {
    expect(findFeature("/static-analysis/sample-123")?.id).toBe(
      "static-analysis"
    );
  });

  it("routes a selected sample through Findings", () => {
    expect(findFeature("/findings/sample-123")?.id).toBe("findings");
  });

  it("routes a selected sample through Indicators", () => {
    expect(findFeature("/indicators/sample-123")?.id).toBe("indicators");
  });

  it("routes a selected case through Reports", () => {
    expect(findFeature("/reports/case-123")?.id).toBe("reports");
  });

  it("routes automated runs through the Dynamic Sandbox feature", () => {
    expect(findFeature("/sandbox/runs/sample-123")?.id).toBe("sandbox");
  });

  it("routes a selected sample through Guided Dynamic", () => {
    expect(findFeature("/guided-run/sample-123")?.id).toBe("guided-run");
  });

  it("routes and decodes a selected case through Evidence Graph", () => {
    expect(findFeature("/evidence-graph/case%20123")?.id).toBe(
      "evidence-graph"
    );
    expect(graphCaseIdFromPath("/evidence-graph/case%20123")).toBe("case 123");
  });
});
