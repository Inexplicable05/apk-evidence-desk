import { app, BrowserWindow, dialog, ipcMain, shell } from "electron";
import { mkdir, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BackendController, BackendState } from "./backend.js";

const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(currentDirectory, "..");

let mainWindow: BrowserWindow | null = null;
let backendController: BackendController | null = null;
let isQuitting = false;

function broadcastBackendState(state: BackendState): void {
  mainWindow?.webContents.send("backend:state-changed", state);
}

async function createWindow(): Promise<void> {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 960,
    minHeight: 640,
    show: false,
    backgroundColor: "#f8f3f3",
    title: "APK Evidence Desk",
    webPreferences: {
      preload: path.join(currentDirectory, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.once("ready-to-show", () => mainWindow?.show());

  const developmentUrl = process.env.VITE_DEV_SERVER_URL;
  if (developmentUrl) {
    await mainWindow.loadURL(developmentUrl);
  } else {
    await mainWindow.loadFile(path.join(projectRoot, "dist", "index.html"));
  }
}

app.whenReady().then(async () => {
  const dataDirectory = process.env.APK_ANALYSIS_DATA_DIR
    ? path.resolve(process.env.APK_ANALYSIS_DATA_DIR)
    : app.getPath("userData");
  await mkdir(dataDirectory, { recursive: true });

  backendController = new BackendController({
    projectRoot,
    dataDirectory,
    logPath: path.join(dataDirectory, "backend.log"),
    onStateChange: broadcastBackendState
  });

  ipcMain.handle("backend:get-state", () => backendController?.getState());
  ipcMain.handle("backend:restart", () => backendController?.restart());
  ipcMain.handle("app:get-platform", () => process.platform);
  ipcMain.handle("file:select-apk", async () => {
    const selection = await dialog.showOpenDialog({
      title: "Select APK evidence",
      properties: ["openFile"],
      filters: [
        { name: "Android packages", extensions: ["apk"] },
        { name: "All files", extensions: ["*"] }
      ]
    });
    if (selection.canceled || !selection.filePaths[0]) {
      return null;
    }
    const selectedPath = selection.filePaths[0];
    const fileStat = await stat(selectedPath);
    return {
      path: selectedPath,
      name: path.basename(selectedPath),
      size: fileStat.size
    };
  });
  ipcMain.handle("file:select-supporting", async () => {
    const selection = await dialog.showOpenDialog({
      title: "Select supporting evidence",
      properties: ["openFile", "multiSelections"]
    });
    if (selection.canceled) {
      return [];
    }
    return Promise.all(
      selection.filePaths.map(async (selectedPath) => ({
        path: selectedPath,
        name: path.basename(selectedPath),
        size: (await stat(selectedPath)).size
      }))
    );
  });
  const verifiedReportPath = async (requestedPath: string) => {
    const resolvedPath = path.resolve(requestedPath);
    const evidenceRoot = path.resolve(dataDirectory, "evidence");
    const relativePath = path.relative(evidenceRoot, resolvedPath);
    if (
      !relativePath ||
      relativePath.startsWith("..") ||
      path.isAbsolute(relativePath)
    ) {
      throw new Error("The report path is outside local evidence storage.");
    }
    const fileStat = await stat(resolvedPath);
    if (!fileStat.isFile()) {
      throw new Error("The report file is unavailable.");
    }
    return resolvedPath;
  };
  ipcMain.handle("report:open-file", async (_event, requestedPath: string) => {
    const verifiedPath = await verifiedReportPath(requestedPath);
    const error = await shell.openPath(verifiedPath);
    if (error) {
      throw new Error(error);
    }
  });
  ipcMain.handle("report:show-file", async (_event, requestedPath: string) => {
    const verifiedPath = await verifiedReportPath(requestedPath);
    shell.showItemInFolder(verifiedPath);
  });

  await createWindow();
  void backendController.start();

  app.on("activate", async () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      await createWindow();
    }
  });
});

app.on("before-quit", () => {
  isQuitting = true;
  backendController?.stop();
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin" || isQuitting) {
    app.quit();
  }
});
