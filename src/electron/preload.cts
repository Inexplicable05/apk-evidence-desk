import { contextBridge, ipcRenderer } from "electron";

interface BackendState {
  status: "starting" | "ready" | "error" | "stopped";
  apiBaseUrl: string | null;
  message: string;
}

contextBridge.exposeInMainWorld("apkAnalysis", {
  getBackendState: (): Promise<BackendState> =>
    ipcRenderer.invoke("backend:get-state"),
  restartBackend: (): Promise<BackendState> =>
    ipcRenderer.invoke("backend:restart"),
  getPlatform: (): Promise<string> => ipcRenderer.invoke("app:get-platform"),
  selectApk: () => ipcRenderer.invoke("file:select-apk"),
  selectSupportingEvidence: () =>
    ipcRenderer.invoke("file:select-supporting"),
  openReportFile: (reportPath: string) =>
    ipcRenderer.invoke("report:open-file", reportPath),
  showReportFile: (reportPath: string) =>
    ipcRenderer.invoke("report:show-file", reportPath),
  onBackendStateChange: (callback: (state: BackendState) => void) => {
    const listener = (_event: Electron.IpcRendererEvent, state: BackendState) =>
      callback(state);
    ipcRenderer.on("backend:state-changed", listener);
    return () => ipcRenderer.removeListener("backend:state-changed", listener);
  }
});
