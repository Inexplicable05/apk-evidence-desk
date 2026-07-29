import type { Feature } from "./types";

export const features: Feature[] = [
  {
    id: "overview",
    label: "System Overview",
    route: "/",
    phase: 1,
    phaseName: "Application Foundation",
    available: true
  },
  {
    id: "cases",
    label: "Cases",
    route: "/cases",
    phase: 2,
    phaseName: "Case Dashboard",
    available: true
  },
  {
    id: "new-case",
    label: "New Case",
    route: "/new-case",
    phase: 3,
    phaseName: "Case Creation and APK Intake",
    available: true
  },
  {
    id: "static-analysis",
    label: "Static Analysis",
    route: "/static-analysis",
    phase: 4,
    phaseName: "Core Static Analysis",
    available: true
  },
  {
    id: "findings",
    label: "Findings",
    route: "/findings",
    phase: 6,
    phaseName: "Findings and Risk Review",
    available: true
  },
  {
    id: "indicators",
    label: "Indicators",
    route: "/indicators",
    phase: 7,
    phaseName: "Indicators and Attribution Leads",
    available: true
  },
  {
    id: "reports",
    label: "Reports",
    route: "/reports",
    phase: 8,
    phaseName: "Reports and Evidence Export",
    available: true
  },
  {
    id: "sandbox",
    label: "Dynamic Sandbox",
    route: "/sandbox",
    phase: 9,
    phaseName: "Dynamic Sandbox Readiness",
    available: true
  },
  {
    id: "guided-run",
    label: "Guided Dynamic",
    route: "/guided-run",
    phase: 11,
    phaseName: "Guided Dynamic Run",
    available: true
  },
  {
    id: "evidence-graph",
    label: "Evidence Graph",
    route: "/evidence-graph",
    phase: 12,
    phaseName: "Evidence Graph and Correlation",
    available: true
  },
  {
    id: "sync",
    label: "Cloud Sync",
    route: "/sync",
    phase: 13,
    phaseName: "Optional Cloud Sync and Collaboration",
    available: false
  },
  {
    id: "settings",
    label: "Settings",
    route: "/settings",
    phase: 14,
    phaseName: "Security, Packaging, and Release Readiness",
    available: false
  }
];

export function findFeature(pathname: string): Feature | undefined {
  if (/^\/cases\/[^/]+$/.test(pathname)) {
    return features.find((feature) => feature.id === "cases");
  }
  if (/^\/static-analysis\/[^/]+$/.test(pathname)) {
    return features.find((feature) => feature.id === "static-analysis");
  }
  if (/^\/findings\/[^/]+$/.test(pathname)) {
    return features.find((feature) => feature.id === "findings");
  }
  if (/^\/indicators\/[^/]+$/.test(pathname)) {
    return features.find((feature) => feature.id === "indicators");
  }
  if (/^\/reports\/[^/]+$/.test(pathname)) {
    return features.find((feature) => feature.id === "reports");
  }
  if (/^\/sandbox\/runs(?:\/[^/]+)?$/.test(pathname)) {
    return features.find((feature) => feature.id === "sandbox");
  }
  if (/^\/guided-run(?:\/[^/]+)?$/.test(pathname)) {
    return features.find((feature) => feature.id === "guided-run");
  }
  if (/^\/evidence-graph(?:\/[^/]+)?$/.test(pathname)) {
    return features.find((feature) => feature.id === "evidence-graph");
  }
  return features.find((feature) => feature.route === pathname);
}

export function caseIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/cases\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function staticSampleIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/static-analysis\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function findingSampleIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/findings\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function indicatorSampleIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/indicators\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function reportCaseIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/reports\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function dynamicSampleIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/sandbox\/runs\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function guidedSampleIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/guided-run\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

export function graphCaseIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/evidence-graph\/([^/]+)$/);
  if (!match) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}
