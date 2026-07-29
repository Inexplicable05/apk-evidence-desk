import { copyFile, mkdir, mkdtemp, stat } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import electronPath from "electron";
import { _electron as electron } from "playwright-core";

const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);
const artifactDirectory = path.join(projectRoot, "artifacts");
await mkdir(artifactDirectory, { recursive: true });
const smokeDataDirectory = await mkdtemp(
  path.join(os.tmpdir(), "apk-evidence-desk-smoke-")
);

const launchEnvironment = {
  ...process.env,
  ELECTRON_DISABLE_SECURITY_WARNINGS: "true",
  APK_ANALYSIS_DATA_DIR: smokeDataDirectory
};
delete launchEnvironment.ELECTRON_RUN_AS_NODE;

const rendererErrors = [];
const electronApp = await electron.launch({
  executablePath: electronPath,
  args: ["."],
  cwd: projectRoot,
  env: launchEnvironment
});

try {
  const window = await electronApp.firstWindow();
  window.on("pageerror", (error) => rendererErrors.push(error.message));
  window.on("console", (message) => {
    if (message.type() === "error") {
      rendererErrors.push(message.text());
    }
  });

  await window.waitForLoadState("domcontentloaded");
  await window.setViewportSize({ width: 1280, height: 820 });
  try {
    await window
      .getByRole("heading", { name: "Investigation workspace" })
      .waitFor();
  } catch (error) {
    await window.screenshot({
      path: path.join(artifactDirectory, "phase-01-launch-failure.png"),
      fullPage: true
    });
    const diagnostic = {
      url: window.url(),
      title: await window.title(),
      body: await window.locator("body").innerText(),
      rendererErrors
    };
    process.stderr.write(`${JSON.stringify(diagnostic, null, 2)}\n`);
    throw error;
  }
  await window
    .getByText("SQLite storage is available.")
    .waitFor({ timeout: 30_000 });

  await window.screenshot({
    path: path.join(artifactDirectory, "phase-01-system-overview.png"),
  });

  await window.getByRole("button", { name: /Cases/ }).click();
  await window
    .getByRole("heading", { name: "No cases yet" })
    .waitFor();

  await window.screenshot({
    path: path.join(artifactDirectory, "phase-02-cases-empty.png"),
  });

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("heading", { name: "Cases", exact: true })
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-02-cases-minimum-viewport.png")
  });

  const viewportMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    bodyOverflow: getComputedStyle(document.body).overflow
  }));
  if (
    viewportMetrics.documentWidth > viewportMetrics.viewportWidth ||
    viewportMetrics.bodyOverflow !== "hidden"
  ) {
    throw new Error(
      `Minimum viewport overflow: ${JSON.stringify(viewportMetrics)}`
    );
  }

  await window
    .getByRole("button", { name: "New case", exact: true })
    .click();
  await window
    .getByRole("heading", { name: "New case" })
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-03-apk-intake.png")
  });

  const intakeMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    hasApkPicker: Boolean(
      [...document.querySelectorAll("button")].find(
        (button) => button.textContent?.trim() === "Select APK"
      )
    )
  }));
  if (
    intakeMetrics.documentWidth > intakeMetrics.viewportWidth ||
    !intakeMetrics.hasApkPicker
  ) {
    throw new Error(
      `APK intake viewport failure: ${JSON.stringify(intakeMetrics)}`
    );
  }

  const sourceFixturePath = path.join(
    projectRoot,
    "backend",
    "tests",
    "fixtures",
    "TestActivity_signed_both.apk"
  );
  const fixturePath = path.join(smokeDataDirectory, "phase-07-fixture.apk");
  await copyFile(sourceFixturePath, fixturePath);
  const pythonPath = path.join(
    projectRoot,
    ".venv",
    process.platform === "win32" ? "Scripts/python.exe" : "bin/python"
  );
  const fixtureUpdate = spawnSync(
    pythonPath,
    [
      "-c",
      [
        "import sys, zipfile",
        "with zipfile.ZipFile(sys.argv[1], 'a') as archive:",
        "    archive.writestr(",
        "        'assets/phase-07-indicators.txt',",
        "        'https://smoke-correlation.example.org/collect\\n',",
        "    )"
      ].join("\n"),
      fixturePath
    ],
    { encoding: "utf8" }
  );
  if (fixtureUpdate.status !== 0) {
    throw new Error(
      `Could not prepare the Phase 07 fixture: ${fixtureUpdate.stderr}`
    );
  }
  const staticRun = await window.evaluate(async (apkPath) => {
    const backend = await window.apkAnalysis.getBackendState();
    if (!backend.apiBaseUrl) {
      throw new Error("The local API URL is unavailable.");
    }
    const intakeResponse = await fetch(`${backend.apiBaseUrl}/api/v1/intakes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_number: "SMOKE-PHASE-05",
        title: "Advanced static analysis smoke test",
        officer_name: "Automated verification",
        agency_unit: null,
        source_description: "Official Androguard benign test fixture.",
        case_notes: null,
        legal_authorization: null,
        collection_timezone: "UTC",
        apk_path: apkPath,
        attachments: []
      })
    });
    let intake = await intakeResponse.json();
    for (let attempt = 0; attempt < 200; attempt += 1) {
      if (
        ["completed", "failed", "cancelled", "duplicate"].includes(
          intake.status
        )
      ) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 30));
      intake = await fetch(
        `${backend.apiBaseUrl}/api/v1/intakes/${intake.id}`
      ).then((response) => response.json());
    }
    if (intake.status !== "completed") {
      throw new Error(`Smoke intake failed: ${JSON.stringify(intake)}`);
    }

    const staticResponse = await fetch(
      `${backend.apiBaseUrl}/api/v1/static-analysis/samples/${intake.result.sample_id}/jobs`,
      { method: "POST" }
    );
    let staticJob = await staticResponse.json();
    for (let attempt = 0; attempt < 400; attempt += 1) {
      if (
        ["partial", "completed", "failed", "cancelled"].includes(
          staticJob.status
        )
      ) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 30));
      staticJob = await fetch(
        `${backend.apiBaseUrl}/api/v1/static-analysis/jobs/${staticJob.id}`
      ).then((response) => response.json());
    }
    if (!["partial", "completed"].includes(staticJob.status)) {
      throw new Error(
        `Static-analysis smoke failed: ${JSON.stringify(staticJob)}`
      );
    }
    return {
      sampleId: intake.result.sample_id,
      status: staticJob.status
    };
  }, fixturePath);

  await window
    .getByRole("button", { name: /^Static Analysis/ })
    .click();
  await window
    .getByText("tests.androguard", { exact: true })
    .waitFor({ timeout: 30_000 });
  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-04-static-overview.png")
  });

  const staticMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    tabOverflow: [...document.querySelectorAll(".result-tabs button")].some(
      (button) => button.scrollWidth > button.clientWidth
    )
  }));
  if (
    staticMetrics.documentWidth > staticMetrics.viewportWidth ||
    staticMetrics.tabOverflow
  ) {
    throw new Error(
      `Static-analysis viewport failure: ${JSON.stringify(staticMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("tab", { name: /Developer signature/ })
    .click();
  await window
    .getByText("Signing certificate", { exact: true })
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-04-static-signature.png")
  });

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.getByRole("tab", { name: /Code & files/ }).click();
  await window.getByText("Archive entries", { exact: true }).waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-05-code-and-files.png")
  });

  await window.setViewportSize({ width: 960, height: 640 });
  await window.getByRole("tab", { name: /Review leads/ }).click();
  await window
    .getByText(
      "Static clues show possible capability. They do not prove the app used that capability on a phone."
    )
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-05-review-leads.png")
  });

  const advancedMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    panelWidth: document.querySelector(".advanced-panel")?.scrollWidth ?? 0,
    resultWidth: document.querySelector(".static-results")?.clientWidth ?? 0,
    selectedTabOverflow: [...document.querySelectorAll(".result-tabs button")]
      .filter((button) => button.getAttribute("aria-selected") === "true")
      .some((button) => button.scrollWidth > button.clientWidth)
  }));
  if (
    advancedMetrics.documentWidth > advancedMetrics.viewportWidth ||
    advancedMetrics.panelWidth > advancedMetrics.resultWidth ||
    advancedMetrics.selectedTabOverflow
  ) {
    throw new Error(
      `Advanced static viewport failure: ${JSON.stringify(advancedMetrics)}`
    );
  }

  await window.getByRole("tab", { name: /Libraries & tools/ }).click();
  const toolCoverage = window.getByText("Analysis tool coverage", {
    exact: true
  });
  await toolCoverage.waitFor();
  await toolCoverage.scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-05-libraries-and-tools.png")
  });

  await window.getByRole("button", { name: /^Findings/ }).click();
  await window.getByText("Explainable risk result", { exact: true }).waitFor({
    timeout: 30_000
  });
  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-06-findings-overview.png")
  });

  const findingsMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    resultWidth: document.querySelector(".findings-results")?.clientWidth ?? 0,
    resultScrollWidth:
      document.querySelector(".findings-results")?.scrollWidth ?? 0,
    possibleLanguage: document.body.textContent?.includes(
      "Possible static capability"
    )
  }));
  if (
    findingsMetrics.documentWidth > findingsMetrics.viewportWidth ||
    findingsMetrics.resultScrollWidth > findingsMetrics.resultWidth ||
    !findingsMetrics.possibleLanguage
  ) {
    throw new Error(
      `Findings viewport or claim-language failure: ${JSON.stringify(findingsMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  const reviewDisposition = window.getByLabel("Disposition");
  await reviewDisposition.selectOption("needs_expert");
  await window
    .getByPlaceholder(
      "Record case relevance, limitations, or referral details"
    )
    .fill("Fixture finding referred for expert confirmation.");
  await window.getByRole("button", { name: "Save review" }).click();
  await window
    .getByText("Last recorded by Automated verification")
    .waitFor({ timeout: 10_000 });
  await window
    .getByText("Case officer review", { exact: true })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-06-finding-review.png")
  });

  const findingRun = await window.evaluate(async () => {
    const backend = await window.apkAnalysis.getBackendState();
    const response = await fetch(`${backend.apiBaseUrl}/api/v1/findings/samples`);
    const body = await response.json();
    const selected = body.samples[0];
    const reviewed = selected.snapshot.findings.find(
      (finding) => finding.review.disposition === "needs_expert"
    );
    if (!reviewed) {
      throw new Error("The finding disposition was not persisted.");
    }
    return {
      overallRisk: selected.snapshot.overall_risk,
      findingCount: selected.snapshot.findings.length,
      reviewedRule: reviewed.rule_id
    };
  });

  await window.getByRole("button", { name: /^Indicators/ }).click();
  await window
    .getByRole("heading", { name: "Technical leads" })
    .waitFor({ timeout: 30_000 });
  const domainLead = window
    .locator(".indicator-row")
    .filter({ hasText: "smoke-correlation.example.org" })
    .first();
  await domainLead.waitFor();
  await domainLead.click();
  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-07-indicators-overview.png")
  });

  const indicatorMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    resultWidth: document.querySelector(".indicators-results")?.clientWidth ?? 0,
    resultScrollWidth:
      document.querySelector(".indicators-results")?.scrollWidth ?? 0,
    legalProcessLanguage: document.body.textContent?.includes(
      "Requires Legal Process"
    ),
    noExternalLookup: document.body.textContent?.includes(
      "No external lookup performed"
    ),
    extractedAnchors: [...document.querySelectorAll("a")].some((anchor) =>
      anchor.textContent?.includes("smoke-correlation.example.org")
    )
  }));
  if (
    indicatorMetrics.documentWidth > indicatorMetrics.viewportWidth ||
    indicatorMetrics.resultScrollWidth > indicatorMetrics.resultWidth ||
    !indicatorMetrics.legalProcessLanguage ||
    !indicatorMetrics.noExternalLookup ||
    indicatorMetrics.extractedAnchors
  ) {
    throw new Error(
      `Indicator viewport or safety failure: ${JSON.stringify(indicatorMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  const indicatorDisposition = window.getByLabel("Disposition");
  await indicatorDisposition.selectOption("relevant");
  await window
    .getByPlaceholder(
      "Record relevance, verification needed, or lawful next step."
    )
    .fill("Fixture infrastructure preserved for correlation review.");
  await window.getByRole("button", { name: "Save review" }).click();
  await window.getByText(/Last saved/).waitFor({ timeout: 10_000 });
  await window
    .getByText("Officer review", { exact: true })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-07-indicator-review.png")
  });

  const indicatorRun = await window.evaluate(async () => {
    const backend = await window.apkAnalysis.getBackendState();
    const response = await fetch(`${backend.apiBaseUrl}/api/v1/indicators`);
    const body = await response.json();
    const selected = body.indicators.find(
      (indicator) =>
        indicator.display_value === "smoke-correlation.example.org"
    );
    const reviewed = selected?.reviews.find(
      (review) => review.disposition === "relevant"
    );
    if (!selected || !reviewed) {
      throw new Error("The indicator review was not persisted.");
    }
    return {
      indicatorCount: body.summary.indicator_count,
      selectedType: selected.indicator_type,
      evidenceSources: selected.observations.length,
      reviewedCase: reviewed.case_number
    };
  });

  await window.getByRole("button", { name: /^Reports/ }).click();
  await window.getByRole("heading", { name: "Issued reports" }).waitFor();
  const generateReportButton = window.getByRole("button", {
    name: "Generate report"
  });
  await generateReportButton.waitFor();
  await window.waitForFunction(() => {
    const button = [...document.querySelectorAll("button")].find(
      (candidate) => candidate.textContent?.trim() === "Generate report"
    );
    return Boolean(button && !button.disabled);
  });
  await generateReportButton.click();
  await window
    .getByRole("heading", { name: "Version 1" })
    .waitFor({ timeout: 30_000 });

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-08-reports-overview.png")
  });

  const reportMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    resultWidth: document.querySelector(".reports-results")?.clientWidth ?? 0,
    resultScrollWidth:
      document.querySelector(".reports-results")?.scrollWidth ?? 0,
    snapshotHash: document.body.textContent?.includes("Snapshot SHA-256"),
    packageHash: document.body.textContent?.includes(
      "Evidence package SHA-256"
    ),
    immutableLanguage: document.body.textContent?.includes(
      "Immutable issued version"
    )
  }));
  if (
    reportMetrics.documentWidth > reportMetrics.viewportWidth ||
    reportMetrics.resultScrollWidth > reportMetrics.resultWidth ||
    !reportMetrics.snapshotHash ||
    !reportMetrics.packageHash ||
    !reportMetrics.immutableLanguage
  ) {
    throw new Error(
      `Report viewport or integrity-label failure: ${JSON.stringify(reportMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("heading", { name: "Issued files" })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-08-report-files.png")
  });

  const reportRun = await window.evaluate(async () => {
    const backend = await window.apkAnalysis.getBackendState();
    const casesResponse = await fetch(`${backend.apiBaseUrl}/api/v1/reports/cases`);
    const body = await casesResponse.json();
    const report = body.cases[0]?.reports[0];
    if (
      !casesResponse.ok ||
      !report ||
      report.status !== "completed" ||
      report.availability !== "available" ||
      report.files.length !== 7
    ) {
      throw new Error("The issued report set was not persisted correctly.");
    }

    const packageFile = report.files.find(
      (file) => file.file_type === "evidence_package_zip"
    );
    const snapshotFile = report.files.find(
      (file) => file.file_type === "snapshot_json"
    );
    const technicalFile = report.files.find(
      (file) => file.file_type === "technical_html"
    );
    if (!packageFile || !snapshotFile || !technicalFile) {
      throw new Error("The report set is missing a required artifact.");
    }

    const [packageResponse, snapshotResponse, technicalResponse] =
      await Promise.all([
        fetch(
          `${backend.apiBaseUrl}/api/v1/reports/files/${packageFile.id}`
        ),
        fetch(
          `${backend.apiBaseUrl}/api/v1/reports/files/${snapshotFile.id}`
        ),
        fetch(
          `${backend.apiBaseUrl}/api/v1/reports/files/${technicalFile.id}`
        )
      ]);
    const packageBytes = new Uint8Array(await packageResponse.arrayBuffer());
    const snapshot = await snapshotResponse.json();
    const technicalHtml = await technicalResponse.text();
    const safetyContract = {
      packageResponse: packageResponse.ok,
      packageSignature:
        packageBytes[0] === 0x50 && packageBytes[1] === 0x4b,
      snapshotResponse: snapshotResponse.ok,
      noFabricatedScreenshots: !Object.hasOwn(snapshot, "dynamic_screenshots"),
      dynamicEvidenceAbsent:
        snapshot.scope.dynamic_evidence_available === false,
      staticEvidenceQualified:
        snapshot.scope.static_evidence_label.includes("Possible"),
      technicalResponse: technicalResponse.ok,
      indicatorsNotHyperlinked: !technicalHtml.includes("<a "),
      staticGuardrail: technicalHtml.includes(
        "Static evidence describes possible capability"
      )
    };
    if (Object.values(safetyContract).some((value) => !value)) {
      throw new Error(
        `A generated report artifact failed its safety contract: ${JSON.stringify(safetyContract)}`
      );
    }

    return {
      version: report.version,
      fileCount: report.files.length,
      packageSha256: packageFile.sha256,
      snapshotSha256: snapshotFile.sha256
    };
  });

  await window.getByRole("button", { name: /^Dynamic Sandbox/ }).click();
  await window
    .getByRole("heading", { name: "Sandbox safety gate" })
    .waitFor();
  await window
    .getByRole("heading", { name: "Installation locked" })
    .waitFor({ timeout: 30_000 });

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-09-sandbox-overview.png")
  });

  const sandboxMetrics = await window.evaluate(() => ({
    viewportWidth: document.documentElement.clientWidth,
    documentWidth: document.documentElement.scrollWidth,
    workspaceWidth:
      document.querySelector(".sandbox-workspace")?.clientWidth ?? 0,
    workspaceScrollWidth:
      document.querySelector(".sandbox-workspace")?.scrollWidth ?? 0,
    installationLocked:
      document.body.textContent?.includes("Installation locked"),
    realRepairGuidance:
      document.body.textContent?.includes("Install Android Studio"),
    noDetectedProfile:
      document.body.textContent?.includes(
        "No Android emulator profiles detected"
      )
  }));
  if (
    sandboxMetrics.documentWidth > sandboxMetrics.viewportWidth ||
    sandboxMetrics.workspaceScrollWidth > sandboxMetrics.workspaceWidth ||
    !sandboxMetrics.installationLocked ||
    !sandboxMetrics.realRepairGuidance ||
    !sandboxMetrics.noDetectedProfile
  ) {
    throw new Error(
      `Sandbox viewport or blocked-state failure: ${JSON.stringify(sandboxMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByText("Install Android Studio and the Android SDK.")
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-09-repair-guidance.png")
  });

  const sandboxRun = await window.evaluate(async () => {
    const backend = await window.apkAnalysis.getBackendState();
    const [sandboxResponse, casesResponse, reportsResponse] =
      await Promise.all([
        fetch(`${backend.apiBaseUrl}/api/v1/sandbox`),
        fetch(`${backend.apiBaseUrl}/api/v1/cases`),
        fetch(`${backend.apiBaseUrl}/api/v1/reports/cases`)
      ]);
    const sandbox = await sandboxResponse.json();
    const cases = await casesResponse.json();
    const reports = await reportsResponse.json();
    const checks = Object.fromEntries(
      sandbox.checks.map((check) => [check.key, check.status])
    );
    if (
      !sandboxResponse.ok ||
      sandbox.state !== "blocked" ||
      sandbox.installation_enabled ||
      checks["android-sdk"] !== "blocked" ||
      checks.virtualization !== "not_checked" ||
      !casesResponse.ok ||
      cases.sandbox_state !== "blocked" ||
      cases.sandbox_installation_enabled
    ) {
      throw new Error("Sandbox readiness did not persist its real blocked state.");
    }

    const reportCase = reports.cases[0];
    const regeneratedResponse = await fetch(
      `${backend.apiBaseUrl}/api/v1/reports/cases/${reportCase.case_id}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sample_ids: reportCase.samples.map((sample) => sample.sample_id)
        })
      }
    );
    const regenerated = await regeneratedResponse.json();
    const snapshotFile = regenerated.files.find(
      (file) => file.file_type === "snapshot_json"
    );
    if (!regeneratedResponse.ok || !snapshotFile) {
      throw new Error("The sandbox-aware report version was not generated.");
    }
    const snapshotResponse = await fetch(
      `${backend.apiBaseUrl}/api/v1/reports/files/${snapshotFile.id}`
    );
    const snapshot = await snapshotResponse.json();
    if (
      !snapshotResponse.ok ||
      snapshot.sandbox_environment?.state !== "blocked" ||
      snapshot.sandbox_environment?.installation_enabled !== false
    ) {
      throw new Error("The report snapshot omitted sandbox readiness evidence.");
    }

    return {
      state: sandbox.state,
      blockedChecks: sandbox.summary.blocked,
      androidSdk: checks["android-sdk"],
      reportVersion: regenerated.version
    };
  });

  await window.getByRole("tab", { name: "Automated runs" }).click();
  await window
    .getByRole("heading", { name: "Automated dynamic runs" })
    .waitFor();
  await window
    .getByRole("heading", { name: "Execution blocked" })
    .waitFor();

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-10-dynamic-runs-blocked.png")
  });

  const dynamicMetrics = await window.evaluate(() => {
    const startButton = [...document.querySelectorAll("button")].find(
      (candidate) =>
        candidate.textContent?.trim() === "Start automated run"
    );
    return {
      viewportWidth: document.documentElement.clientWidth,
      documentWidth: document.documentElement.scrollWidth,
      workspaceWidth:
        document.querySelector(".dynamic-workspace")?.clientWidth ?? 0,
      workspaceScrollWidth:
        document.querySelector(".dynamic-workspace")?.scrollWidth ?? 0,
      executionBlocked:
        document.body.textContent?.includes("Execution blocked"),
      honestEmptyState:
        document.body.textContent?.includes("No automated runs"),
      startDisabled: Boolean(startButton?.disabled)
    };
  });
  if (
    dynamicMetrics.documentWidth > dynamicMetrics.viewportWidth ||
    dynamicMetrics.workspaceScrollWidth > dynamicMetrics.workspaceWidth ||
    !dynamicMetrics.executionBlocked ||
    !dynamicMetrics.honestEmptyState ||
    !dynamicMetrics.startDisabled
  ) {
    throw new Error(
      `Dynamic run viewport or blocked-state failure: ${JSON.stringify(dynamicMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("heading", { name: "No automated runs" })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-10-dynamic-runs-minimum.png")
  });

  const dynamicRun = await window.evaluate(async (sampleId) => {
    const backend = await window.apkAnalysis.getBackendState();
    const [workspaceResponse, createResponse] = await Promise.all([
      fetch(`${backend.apiBaseUrl}/api/v1/dynamic-runs`),
      fetch(
        `${backend.apiBaseUrl}/api/v1/dynamic-runs/samples/${sampleId}`,
        { method: "POST" }
      )
    ]);
    const workspace = await workspaceResponse.json();
    if (
      !workspaceResponse.ok ||
      workspace.sandbox_state !== "blocked" ||
      workspace.installation_enabled ||
      workspace.summary.run_count !== 0 ||
      createResponse.status !== 409
    ) {
      throw new Error(
        "The Phase 10 API did not enforce the sandbox execution gate."
      );
    }
    return {
      state: workspace.sandbox_state,
      samples: workspace.summary.sample_count,
      runs: workspace.summary.run_count,
      createStatus: createResponse.status
    };
  }, staticRun.sampleId);
  const expectedConflictIndex = rendererErrors.findIndex((message) =>
    message.includes("status of 409 (Conflict)")
  );
  if (expectedConflictIndex >= 0) {
    rendererErrors.splice(expectedConflictIndex, 1);
  }

  await window.getByRole("button", { name: /^Guided Dynamic/ }).click();
  await window
    .getByRole("heading", { name: "Guided sandbox session" })
    .waitFor();
  await window
    .getByRole("heading", { name: "Never enter real credentials or case data" })
    .waitFor();

  const consentCheckbox = window.getByRole("checkbox");
  const guidedStart = window.getByRole("button", {
    name: "Start guided session"
  });
  if (!(await guidedStart.isDisabled())) {
    throw new Error("Guided execution was enabled before consent and readiness.");
  }
  await consentCheckbox.check();
  if (!(await guidedStart.isDisabled())) {
    throw new Error("Consent bypassed the Phase 9 guided-execution gate.");
  }

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-11-guided-blocked.png")
  });

  const guidedMetrics = await window.evaluate(() => {
    const workspace = document.querySelector(".guided-workspace");
    return {
      viewportWidth: document.documentElement.clientWidth,
      documentWidth: document.documentElement.scrollWidth,
      workspaceWidth: workspace?.clientWidth ?? 0,
      workspaceScrollWidth: workspace?.scrollWidth ?? 0,
      executionBlocked:
        document.body.textContent?.includes("Guided execution blocked") ?? false,
      credentialWarning:
        document.body.textContent?.includes(
          "Never enter real credentials or case data"
        ) ?? false
    };
  });
  if (
    guidedMetrics.documentWidth > guidedMetrics.viewportWidth ||
    guidedMetrics.workspaceScrollWidth > guidedMetrics.workspaceWidth ||
    !guidedMetrics.executionBlocked ||
    !guidedMetrics.credentialWarning
  ) {
    throw new Error(
      `Guided session viewport or safety-state failure: ${JSON.stringify(guidedMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("heading", { name: "Never enter real credentials or case data" })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-11-guided-minimum.png")
  });

  const guidedRun = await window.evaluate(async (sampleId) => {
    const backend = await window.apkAnalysis.getBackendState();
    const [workspaceResponse, createResponse] = await Promise.all([
      fetch(`${backend.apiBaseUrl}/api/v1/guided-sessions`),
      fetch(
        `${backend.apiBaseUrl}/api/v1/guided-sessions/samples/${sampleId}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ consented: true })
        }
      )
    ]);
    const workspace = await workspaceResponse.json();
    if (
      !workspaceResponse.ok ||
      workspace.sandbox_state !== "blocked" ||
      workspace.installation_enabled ||
      workspace.summary.session_count !== 0 ||
      createResponse.status !== 409
    ) {
      throw new Error(
        "The Phase 11 API did not enforce consent and the sandbox execution gate."
      );
    }
    return {
      state: workspace.sandbox_state,
      samples: workspace.summary.sample_count,
      sessions: workspace.summary.session_count,
      createStatus: createResponse.status
    };
  }, staticRun.sampleId);
  const guidedConflictIndex = rendererErrors.findIndex((message) =>
    message.includes("status of 409 (Conflict)")
  );
  if (guidedConflictIndex >= 0) {
    rendererErrors.splice(guidedConflictIndex, 1);
  }

  const correlationFixturePath = path.join(
    smokeDataDirectory,
    "phase-12-correlation-fixture.apk"
  );
  await copyFile(fixturePath, correlationFixturePath);
  const correlationFixtureUpdate = spawnSync(
    pythonPath,
    [
      "-c",
      [
        "import sys, zipfile",
        "with zipfile.ZipFile(sys.argv[1], 'a') as archive:",
        "    archive.writestr(",
        "        'assets/phase-12-distinct-sample.txt',",
        "        'Independent evidence copy for correlation validation.\\n',",
        "    )"
      ].join("\n"),
      correlationFixturePath
    ],
    { encoding: "utf8" }
  );
  if (correlationFixtureUpdate.status !== 0) {
    throw new Error(
      `Could not prepare the Phase 12 fixture: ${correlationFixtureUpdate.stderr}`
    );
  }
  const correlationSample = await window.evaluate(async (apkPath) => {
    const backend = await window.apkAnalysis.getBackendState();
    const intakeResponse = await fetch(`${backend.apiBaseUrl}/api/v1/intakes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_number: "SMOKE-PHASE-12",
        title: "Cross-case correlation smoke test",
        officer_name: "Automated verification",
        agency_unit: null,
        source_description: "Independent APK evidence with a shared indicator.",
        case_notes: null,
        legal_authorization: null,
        collection_timezone: "UTC",
        apk_path: apkPath,
        attachments: []
      })
    });
    let intake = await intakeResponse.json();
    for (let attempt = 0; attempt < 200; attempt += 1) {
      if (["completed", "failed", "cancelled", "duplicate"].includes(intake.status)) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 30));
      intake = await fetch(
        `${backend.apiBaseUrl}/api/v1/intakes/${intake.id}`
      ).then((response) => response.json());
    }
    if (intake.status !== "completed") {
      throw new Error(
        `Phase 12 correlation intake failed: ${JSON.stringify(intake)}`
      );
    }
    const staticResponse = await fetch(
      `${backend.apiBaseUrl}/api/v1/static-analysis/samples/${intake.result.sample_id}/jobs`,
      { method: "POST" }
    );
    let staticJob = await staticResponse.json();
    for (let attempt = 0; attempt < 400; attempt += 1) {
      if (["partial", "completed", "failed", "cancelled"].includes(staticJob.status)) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 30));
      staticJob = await fetch(
        `${backend.apiBaseUrl}/api/v1/static-analysis/jobs/${staticJob.id}`
      ).then((response) => response.json());
    }
    if (!["partial", "completed"].includes(staticJob.status)) {
      throw new Error(
        `Phase 12 correlation analysis failed: ${JSON.stringify(staticJob)}`
      );
    }
    return {
      caseId: intake.result.case_id,
      sampleId: intake.result.sample_id,
      staticStatus: staticJob.status
    };
  }, correlationFixturePath);

  await window.getByRole("button", { name: /^Evidence Graph/ }).click();
  await window
    .getByRole("heading", { name: "Evidence graph" })
    .waitFor({ timeout: 30_000 });
  await window
    .getByText("Investigative correlation, not identity proof")
    .waitFor();
  await window.locator(".evidence-graph-node").first().waitFor();
  await window.locator(".react-flow__edge").first().waitFor();

  await window.setViewportSize({ width: 1280, height: 820 });
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-12-evidence-graph.png")
  });

  const graphMetrics = await window.evaluate(() => {
    const workspace = document.querySelector(".graph-workspace");
    const canvas = document.querySelector(".graph-canvas");
    return {
      viewportWidth: document.documentElement.clientWidth,
      documentWidth: document.documentElement.scrollWidth,
      workspaceWidth: workspace?.clientWidth ?? 0,
      workspaceScrollWidth: workspace?.scrollWidth ?? 0,
      canvasWidth: canvas?.clientWidth ?? 0,
      canvasHeight: canvas?.clientHeight ?? 0,
      nodeCount: document.querySelectorAll(".evidence-graph-node").length,
      edgeCount: document.querySelectorAll(".react-flow__edge").length
    };
  });
  if (
    graphMetrics.documentWidth > graphMetrics.viewportWidth ||
    graphMetrics.workspaceScrollWidth > graphMetrics.workspaceWidth ||
    graphMetrics.canvasWidth < 300 ||
    graphMetrics.canvasHeight < 400 ||
    graphMetrics.nodeCount < 4 ||
    graphMetrics.edgeCount < 3
  ) {
    throw new Error(
      `Evidence graph viewport or render failure: ${JSON.stringify(graphMetrics)}`
    );
  }

  await window.setViewportSize({ width: 960, height: 640 });
  await window
    .getByRole("heading", { name: "Evidence graph" })
    .scrollIntoViewIfNeeded();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-12-evidence-graph-minimum.png")
  });

  const graphRun = await window.evaluate(async (caseId) => {
    const backend = await window.apkAnalysis.getBackendState();
    const response = await fetch(
      `${backend.apiBaseUrl}/api/v1/evidence-graph?case_id=${encodeURIComponent(caseId)}`
    );
    const graph = await response.json();
    const shared = graph.relationships.find(
      (item) => item.relationship_type === "shared_domain"
    );
    if (
      !response.ok ||
      !shared ||
      shared.relationship_class !== "inferred" ||
      shared.suppressed ||
      shared.sources.length < 2 ||
      graph.summary.observed_count < 1
    ) {
      throw new Error(
        `The Phase 12 API did not preserve the cross-case evidence basis: ${JSON.stringify(graph.summary)}`
      );
    }
    return {
      nodes: graph.summary.node_count,
      relationships: graph.summary.relationship_count,
      observed: graph.summary.observed_count,
      inferred: graph.summary.inferred_count,
      sharedSources: shared.sources.length,
      redacted: graph.summary.redacted_node_count
    };
  }, correlationSample.caseId);

  await window.getByRole("button", { name: /^Cloud Sync/ }).click();
  await window
    .getByText(
      "To be built in Phase 13: Optional Cloud Sync and Collaboration."
    )
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-12-future-feature-guard.png")
  });

  const databasePath = path.join(
    smokeDataDirectory,
    "apk_evidence_desk.sqlite3"
  );
  const databaseStat = await stat(databasePath);

  if (!databaseStat.isFile()) {
    throw new Error("Electron did not create the SQLite database.");
  }

  if (rendererErrors.length > 0) {
    throw new Error(`Renderer errors: ${rendererErrors.join(" | ")}`);
  }

  process.stdout.write(
    JSON.stringify(
      {
        status: "passed",
        databasePath,
        screenshots: [
          "artifacts/phase-01-system-overview.png",
          "artifacts/phase-02-cases-empty.png",
          "artifacts/phase-02-cases-minimum-viewport.png",
          "artifacts/phase-03-apk-intake.png",
          "artifacts/phase-04-static-overview.png",
          "artifacts/phase-04-static-signature.png",
          "artifacts/phase-05-code-and-files.png",
          "artifacts/phase-05-review-leads.png",
          "artifacts/phase-05-libraries-and-tools.png",
          "artifacts/phase-06-findings-overview.png",
          "artifacts/phase-06-finding-review.png",
          "artifacts/phase-07-indicators-overview.png",
          "artifacts/phase-07-indicator-review.png",
          "artifacts/phase-08-reports-overview.png",
          "artifacts/phase-08-report-files.png",
          "artifacts/phase-09-sandbox-overview.png",
          "artifacts/phase-09-repair-guidance.png",
          "artifacts/phase-10-dynamic-runs-blocked.png",
          "artifacts/phase-10-dynamic-runs-minimum.png",
          "artifacts/phase-11-guided-blocked.png",
          "artifacts/phase-11-guided-minimum.png",
          "artifacts/phase-12-evidence-graph.png",
          "artifacts/phase-12-evidence-graph-minimum.png",
          "artifacts/phase-12-future-feature-guard.png"
        ],
        staticStatus: staticRun.status,
        findings: findingRun,
        indicators: indicatorRun,
        reports: reportRun,
        sandbox: sandboxRun,
        dynamic: dynamicRun,
        guided: guidedRun,
        graph: graphRun
      },
      null,
      2
    )
  );
} finally {
  await electronApp.close();
}
