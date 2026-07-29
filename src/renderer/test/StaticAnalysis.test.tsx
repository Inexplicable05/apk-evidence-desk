import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadStaticSamples,
  retryStaticAnalysis,
  startStaticAnalysis
} from "../src/api";
import { StaticAnalysis } from "../src/components/StaticAnalysis";
import type { StaticJob, StaticResult, StaticSample } from "../src/types";

vi.mock("../src/api", () => ({
  loadStaticSamples: vi.fn(),
  startStaticAnalysis: vi.fn(),
  getStaticJob: vi.fn(),
  cancelStaticAnalysis: vi.fn(),
  retryStaticAnalysis: vi.fn()
}));

const result: StaticResult = {
  tool: { name: "Androguard", version: "4.1.4" },
  identity: {
    app_name: "Evidence App",
    package_name: "org.example.evidence",
    version_name: "1.0",
    version_code: "1",
    minimum_sdk: "23",
    target_sdk: "35",
    main_activity: "org.example.evidence.MainActivity",
    architectures: ["arm64-v8a"],
    dex_files: ["classes.dex"],
    native_libraries: ["lib/arm64-v8a/libsample.so"],
    claim_label: "Found in APK"
  },
  signature: {
    signed: true,
    detected_schemes: { v1: true, v2: true, v3: false, v4: null },
    integrity_verification: {
      status: "not_available",
      tool: "apksigner",
      detail: "Signature integrity could not be independently verified.",
      schemes: {}
    },
    certificates: [
      {
        sha256: "b".repeat(64),
        sha1: "c".repeat(40),
        subject: "CN=Evidence Test",
        issuer: "CN=Evidence Test",
        serial_number: "100",
        signature_algorithm: "rsassa_pkcs1v15",
        hash_algorithm: "sha256",
        valid_from: "2025-01-01T00:00:00Z",
        valid_until: "2035-01-01T00:00:00Z",
        debug_certificate: false,
        claim_label: "Found in APK"
      }
    ],
    claim_label: "Found in APK"
  },
  permissions: [
    {
      name: "android.permission.READ_SMS",
      short_name: "READ SMS",
      group: "Messages",
      risk: "high",
      explanation: "Can read SMS messages stored on the phone.",
      claim_label: "Requested by APK"
    }
  ],
  components: [
    {
      kind: "activity",
      name: "org.example.evidence.MainActivity",
      exported: true,
      exported_basis: "explicit",
      permission: null,
      intent_filters: [],
      deep_links: [],
      claim_label: "Found in APK"
    }
  ],
  behaviors: [],
  configuration: {
    debuggable: false,
    allow_backup: true,
    uses_cleartext_traffic: null,
    network_security_config: null
  },
  advanced: {
    inventory: {
      entry_count: 12,
      inspected_entry_count: 12,
      total_uncompressed_size: 8192,
      categories: [
        { name: "DEX bytecode", count: 1 },
        { name: "Native library", count: 1 },
        { name: "Resource or asset", count: 10 }
      ],
      notable_files: [
        {
          path: "classes.dex",
          category: "DEX bytecode",
          size: 4096,
          compressed_size: 2048,
          flags: []
        }
      ],
      dex_summaries: [
        {
          path: "classes.dex",
          strings: 200,
          method_references: 80,
          classes: 30
        }
      ],
      limits: { maximum_entries: 5000 },
      anomaly_counts: {},
      uniform_timestamp: false
    },
    code_index: {
      indexed_strings: 200,
      method_references: 80,
      class_names: 30,
      app_owned_classes: 12,
      other_classes: 18,
      source_artifact: "advanced-source-index.json"
    },
    findings: [
      {
        id: "dynamic_code_loading",
        title: "Dynamic code-loading clue",
        severity: "high",
        confidence: "high",
        summary: "The app references a mechanism that can load code later.",
        evidence: [
          {
            value: "Ldalvik/system/DexClassLoader;",
            source: "classes.dex"
          }
        ],
        sources: ["classes.dex"],
        claim_label: "Suspected capability",
        review_status: "Needs Expert Review"
      }
    ],
    indicators: [
      {
        type: "URL",
        value: "https://command.example.test/check",
        sensitive: false,
        fingerprint: null,
        sources: ["classes.dex"],
        occurrences: 1,
        claim_label: "Found in APK",
        review_status: "Needs Expert Review"
      },
      {
        type: "Secret",
        value: "AKIA...CDEF",
        sensitive: true,
        fingerprint: "d".repeat(64),
        sources: ["assets/config.json"],
        occurrences: 1,
        secret_kind: "AWS access key",
        claim_label: "Found in APK",
        review_status: "Needs Expert Review"
      }
    ],
    sdks: [
      {
        id: "com.google.firebase",
        name: "Firebase",
        category: "Analytics and cloud services",
        package_prefix: "com.google.firebase",
        class_count: 8,
        ownership: "Third-party code",
        confidence: "high",
        claim_label: "Found in code",
        review_status: "Needs Expert Review"
      }
    ],
    protections: [],
    integrity_checks: [
      {
        id: "unsafe_paths",
        title: "Unsafe archive paths",
        status: "not_found",
        detail: "No unsafe paths were found.",
        claim_label: "Found in APK"
      },
      {
        id: "repackaging",
        title: "Repackaging assessment",
        status: "not_determined",
        detail: "A trusted original is required.",
        claim_label: "Analysis limitation"
      }
    ],
    adapters: [
      {
        id: "androguard_advanced",
        name: "Androguard advanced index",
        status: "completed",
        adapter_version: "1.0.0",
        engine_version: "4.1.4",
        optional: false,
        detail: "Built-in index completed."
      },
      {
        id: "apkid",
        name: "APKiD",
        status: "unavailable",
        adapter_version: null,
        engine_version: null,
        optional: true,
        detail: "Optional tool is not installed; built-in checks continued."
      }
    ],
    rule_set: {
      name: "APK Evidence Desk advanced static rules",
      version: "1.0.0"
    },
    partial_reasons: [],
    claim_label: "Static code evidence",
    limitations: [
      "Static clues describe possible capability and do not prove behavior."
    ]
  },
  partial_reasons: [
    "Signature integrity could not be independently verified."
  ]
};

const partialJob: StaticJob = {
  id: "job-1",
  sample_id: "sample-1",
  status: "partial",
  progress: 100,
  message: "Core evidence extracted with a limitation.",
  error_code: null,
  partial_reason: "apksigner is unavailable.",
  tool_name: "Androguard",
  tool_version: "4.1.4",
  created_at: "2026-07-29T10:00:00Z",
  started_at: "2026-07-29T10:00:01Z",
  completed_at: "2026-07-29T10:00:02Z",
  result
};

const sample: StaticSample = {
  sample_id: "sample-1",
  case_id: "case-1",
  case_number: "CYBER-2026-001",
  case_title: "Evidence app inquiry",
  apk_filename: "evidence.apk",
  sha256: "a".repeat(64),
  file_size: 4096,
  static_status: "partial",
  latest_job: partialJob
};

function renderPage() {
  return render(
    <StaticAnalysis
      apiBaseUrl="http://127.0.0.1:8000"
      serviceError={null}
      initialSampleId={null}
      onCreateCase={vi.fn()}
      onOpenCase={vi.fn()}
      onSelectSample={vi.fn()}
    />
  );
}

describe("StaticAnalysis", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows a real empty state when no APK has been preserved", async () => {
    vi.mocked(loadStaticSamples).mockResolvedValue({ samples: [] });
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "No APK evidence available" })
    ).toBeVisible();
    expect(screen.queryByText("evidence.apk")).not.toBeInTheDocument();
  });

  it("presents extracted evidence with explicit claim labels", async () => {
    vi.mocked(loadStaticSamples).mockResolvedValue({ samples: [sample] });
    renderPage();

    expect((await screen.findAllByText("evidence.apk")).length).toBe(2);
    expect(screen.getByText("org.example.evidence")).toBeVisible();
    expect(screen.getByText("Analysis completed with a limitation")).toBeVisible();

    fireEvent.click(screen.getByRole("tab", { name: /Phone access/ }));
    expect(screen.getByText("READ SMS")).toBeVisible();
    expect(screen.getByText("Requested by APK")).toBeVisible();

    fireEvent.click(screen.getByRole("tab", { name: /Developer signature/ }));
    expect(screen.getAllByText("CN=Evidence Test")).toHaveLength(2);
    expect(screen.getByText("Signature verification is partial")).toBeVisible();
  });

  it("separates advanced review leads from confirmed behavior", async () => {
    vi.mocked(loadStaticSamples).mockResolvedValue({ samples: [sample] });
    renderPage();

    fireEvent.click(await screen.findByRole("tab", { name: /Code & files/ }));
    expect(screen.getByText("Indexed strings")).toBeVisible();
    expect(screen.getByText("Repackaging assessment")).toBeVisible();

    fireEvent.click(screen.getByRole("tab", { name: /Review leads/ }));
    expect(screen.getByText("Dynamic code-loading clue")).toBeVisible();
    expect(screen.getAllByText("Needs Expert Review").length).toBeGreaterThan(0);
    expect(screen.getByText("AKIA...CDEF")).toBeVisible();
    expect(
      screen.queryByRole("link", { name: "https://command.example.test/check" })
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Libraries & tools/ }));
    expect(screen.getByText("Firebase")).toBeVisible();
    expect(screen.getByText("APKiD")).toBeVisible();
    expect(screen.getByText("unavailable")).toBeVisible();
  });

  it("starts analysis for a preserved sample with no prior result", async () => {
    const unexamined = { ...sample, static_status: "not_started" as const, latest_job: null };
    vi.mocked(loadStaticSamples).mockResolvedValue({ samples: [unexamined] });
    vi.mocked(startStaticAnalysis).mockResolvedValue(partialJob);
    vi.mocked(retryStaticAnalysis).mockResolvedValue(partialJob);
    renderPage();

    fireEvent.click(
      await screen.findByRole("button", { name: "Start analysis" })
    );

    await waitFor(() =>
      expect(startStaticAnalysis).toHaveBeenCalledWith(
        "http://127.0.0.1:8000",
        "sample-1"
      )
    );
    expect(await screen.findByText("org.example.evidence")).toBeVisible();
  });
});
