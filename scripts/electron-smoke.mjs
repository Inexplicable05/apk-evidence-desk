import { mkdir, mkdtemp, stat } from "node:fs/promises";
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

  await window
    .getByRole("button", { name: /^Static Analysis/ })
    .click();
  await window
    .getByText("To be built in Phase 04: Core Static Analysis.")
    .waitFor();
  await window.screenshot({
    path: path.join(artifactDirectory, "phase-03-future-feature-guard.png")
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
          "artifacts/phase-03-future-feature-guard.png"
        ]
      },
      null,
      2
    )
  );
} finally {
  await electronApp.close();
}
