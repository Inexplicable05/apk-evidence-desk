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
  await window
    .getByText("To be built in Phase 08: Reports and Evidence Export.")
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-07-future-feature-guard.png")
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
          "artifacts/phase-07-future-feature-guard.png"
        ],
        staticStatus: staticRun.status,
        findings: findingRun,
        indicators: indicatorRun
      },
      null,
      2
    )
  );
} finally {
  await electronApp.close();
}
