import type { DiscoverResult, NetworkInfo, PortScanRequest, PortScanResult } from "../shared/types";

/** Error thrown when the Rust CLI exits non-zero or its output is unusable. */
export class RustCliError extends Error {
  constructor(
    message: string,
    public readonly exitCode: number | null,
    public readonly stderr: string,
    public readonly killedBySafetyDeadline = false,
  ) {
    super(message);
    this.name = "RustCliError";
  }
}

interface RawRunResult {
  stdout: string;
  stderr: string;
  code: number | null;
  cancelled: boolean;
}

/**
 * Process boundary to the Rust scanning engine. Every call is a `Bun.spawn`
 * with an explicit argv array — user input never passes through a shell, so
 * there is no command-injection surface. A per-invocation safety deadline and
 * {@link RustCli.cancel} guarantee that a wedged CLI can always be killed.
 */
export class RustCli {
  private currentProcess: Bun.Subprocess | null = null;

  constructor(
    private readonly bin: string,
    private readonly maxRunMs: number = 120_000,
  ) {}

  /** Requests termination of the currently running CLI process (if any). */
  cancel(): void {
    this.currentProcess?.kill();
  }

  get running(): boolean {
    return this.currentProcess !== null;
  }

  async info(): Promise<NetworkInfo> {
    return this.runJson<NetworkInfo>(["info", "--json"], "info");
  }

  /** One discovery sweep via `portwatch discover --subnet <s> --json`. */
  async discover(subnet: string, timeoutSeconds: number, historyPath?: string): Promise<DiscoverResult> {
    const args = [
      "discover",
      "--subnet",
      subnet,
      "--timeout",
      String(timeoutSeconds),
      "--json",
    ];
    if (historyPath) args.push("--history", historyPath);
    return this.runJson<DiscoverResult>(args, `discover ${subnet}`);
  }

  /** One host/port scan via `portwatch ports --host <h> --ports <list> --json`. */
  async ports(request: PortScanRequest): Promise<PortScanResult> {
    const ports = [...new Set(request.ports)].join(",");
    const args = ["ports", "--host", request.host, "--ports", ports, "--json"];
    if (request.timeoutSeconds !== undefined) args.push("--timeout", String(request.timeoutSeconds));
    return this.runJson<PortScanResult>(args, `ports ${request.host}`);
  }

  // -----------------------------------------------------------------------
  // internals
  // -----------------------------------------------------------------------

  private async rawRun(args: string[]): Promise<RawRunResult> {
    const proc = Bun.spawn([this.bin, ...args], { stdout: "pipe", stderr: "pipe" });
    this.currentProcess = proc;

    let deadlineHit = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    try {
      const code = await Promise.race([
        proc.exited,
        new Promise<null>((resolve) => {
          timer = setTimeout(() => {
            deadlineHit = true;
            proc.kill();
            resolve(null);
          }, this.maxRunMs);
          if (typeof timer.unref === "function") timer.unref();
        }),
      ]);

      // Drain both pipes; if killed they still resolve with whatever was written.
      const [stdout, stderr] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);

      return { stdout, stderr, code: deadlineHit ? null : (code as number), cancelled: deadlineHit };
    } finally {
      if (timer) clearTimeout(timer);
      this.currentProcess = null;
    }
  }

  private async runJson<T>(args: string[], label: string): Promise<T> {
    const result = await this.rawRun(args);

    if (result.cancelled) {
      throw new RustCliError(
        `Rust CLI "${label}" exceeded the ${this.maxRunMs} ms safety deadline and was cancelled`,
        null,
        result.stderr,
        true,
      );
    }

    if (result.code !== 0) {
      const detail = extractCliErrorMessage(result.stderr) ?? `exit code ${result.code}`;
      throw new RustCliError(`Rust CLI "${label}" failed: ${detail}`, result.code, result.stderr);
    }

    // The CLI prints exactly one JSON document on stdout for --json commands.
    const line = result.stdout.split("\n").find((l) => l.trim().length > 0);
    if (!line) {
      throw new RustCliError(`Rust CLI "${label}" produced no output`, result.code, result.stderr);
    }

    try {
      return JSON.parse(line) as T;
    } catch (error) {
      throw new RustCliError(
        `Rust CLI "${label}" emitted unparseable output: ${(error as Error).message}`,
        result.code,
        line.slice(0, 200),
      );
    }
  }
}

/** Pulls the human message out of `portwatch: error: <msg>` lines. */
function extractCliErrorMessage(stderr: string): string | null {
  const match = /portwatch: error:\s*(.+?)(\n|$)/.exec(stderr);
  return match ? match[1].trim() : stderr.trim().slice(-200) || null;
}