import { ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { appendFile } from "node:fs/promises";
import net from "node:net";
import path from "node:path";

export type BackendStatus = "starting" | "ready" | "error" | "stopped";

export interface BackendState {
  status: BackendStatus;
  apiBaseUrl: string | null;
  message: string;
}

interface BackendControllerOptions {
  projectRoot: string;
  dataDirectory: string;
  logPath: string;
  onStateChange: (state: BackendState) => void;
}

const STARTUP_TIMEOUT_MS = 20_000;

async function reserveFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close((error) => (error ? reject(error) : resolve(port)));
    });
  });
}

async function waitForHealth(apiBaseUrl: string): Promise<void> {
  const deadline = Date.now() + STARTUP_TIMEOUT_MS;

  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${apiBaseUrl}/api/v1/health`);
      if (response.ok) {
        return;
      }
    } catch {
      // The service may still be binding the selected port.
    }

    await new Promise((resolve) => setTimeout(resolve, 250));
  }

  throw new Error("The local analysis service did not become ready in time.");
}

export class BackendController {
  private child: ChildProcessWithoutNullStreams | null = null;
  private state: BackendState = {
    status: "stopped",
    apiBaseUrl: null,
    message: "Local service is stopped."
  };

  constructor(private readonly options: BackendControllerOptions) {}

  getState(): BackendState {
    return this.state;
  }

  private setState(state: BackendState): void {
    this.state = state;
    this.options.onStateChange(state);
  }

  private async writeLog(chunk: Buffer): Promise<void> {
    try {
      await appendFile(this.options.logPath, chunk);
    } catch {
      // A logging failure must not crash the desktop process.
    }
  }

  async start(): Promise<BackendState> {
    if (this.child && this.state.status !== "error") {
      return this.state;
    }

    this.setState({
      status: "starting",
      apiBaseUrl: null,
      message: "Starting local analysis service..."
    });

    try {
      const port = await reserveFreePort();
      const apiBaseUrl = `http://127.0.0.1:${port}`;
      const pythonCommand =
        process.env.APK_ANALYSIS_PYTHON ??
        (process.platform === "win32"
          ? path.join(this.options.projectRoot, ".venv", "Scripts", "python.exe")
          : path.join(this.options.projectRoot, ".venv", "bin", "python"));

      this.child = spawn(
        pythonCommand,
        [
          "-m",
          "backend.app.main",
          "--host",
          "127.0.0.1",
          "--port",
          String(port)
        ],
        {
          cwd: this.options.projectRoot,
          env: {
            ...process.env,
            APK_ANALYSIS_DATA_DIR: this.options.dataDirectory,
            PYTHONUNBUFFERED: "1"
          },
          windowsHide: true
        }
      );

      this.child.stdout.on("data", (chunk: Buffer) => void this.writeLog(chunk));
      this.child.stderr.on("data", (chunk: Buffer) => void this.writeLog(chunk));
      this.child.once("error", (error) => {
        this.child = null;
        this.setState({
          status: "error",
          apiBaseUrl: null,
          message: `Local service failed to start: ${error.message}`
        });
      });
      this.child.once("exit", (code) => {
        this.child = null;
        if (this.state.status !== "stopped") {
          this.setState({
            status: "error",
            apiBaseUrl: null,
            message: `Local service stopped unexpectedly${
              code === null ? "." : ` with code ${code}.`
            }`
          });
        }
      });

      await waitForHealth(apiBaseUrl);
      this.setState({
        status: "ready",
        apiBaseUrl,
        message: "Local analysis service is ready."
      });
    } catch (error) {
      this.stop();
      const message =
        error instanceof Error ? error.message : "Unknown local service error.";
      this.setState({
        status: "error",
        apiBaseUrl: null,
        message
      });
    }

    return this.state;
  }

  async restart(): Promise<BackendState> {
    this.stop();
    return this.start();
  }

  stop(): void {
    if (this.child) {
      this.setState({
        status: "stopped",
        apiBaseUrl: null,
        message: "Local service is stopped."
      });
      this.child.kill();
      this.child = null;
    }
  }
}
