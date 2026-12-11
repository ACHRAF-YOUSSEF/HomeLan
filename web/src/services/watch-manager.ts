import type { WatchPhase, WatchStatus } from "../shared/types";
import type { DeviceStore } from "./device-store";
import type { RustCli } from "./rust-cli";

export const MIN_INTERVAL_S = 0.5;
export const MAX_INTERVAL_S = 3_600;
export const MIN_TIMEOUT_S = 0.05;
export const MAX_TIMEOUT_S = 60;
/** Mirrors the Rust CLI guard: refuse blocks bigger than this before spawning. */
const MAX_USABLE_ADDRESSES = 65_536;

export interface WatchManagerDeps {
  cli: RustCli;
  store: DeviceStore;
  broadcast: (type: "scan" | "watch_state", payload: unknown) => void;
  historyPath?: string;
}

/** Parses a CIDR into [address, prefix], returning null for malformed input. */
export function parseCidr(subnet: string): { address: string; prefix: number } | null {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(subnet.trim());
  if (!match) return null;
  const prefix = Number(match[2]);
  if (prefix > 32) return null;
  for (const part of match[1].split(".")) if (Number(part) > 255) return null;
  return { address: match[1], prefix };
}

/** Usable-address count with the same semantics as the Rust engine's guard. */
export function usableAddresses(prefix: number): number {
  return prefix >= 32 ? (prefix === 31 ? 2 : 1) : 2 ** (32 - prefix);
}

/**
 * Drives continuous discovery by repeatedly spawning the Rust CLI (the single
 * source of truth for scanning — no reimplementation here). Cycles overlap
 * never: each cycle awaits before the next is scheduled, and `cancel()` can
 * kill an in-flight scan process. A generation counter makes pause/stop race
 * conditions safe against already-scheduled callbacks.
 */
export class WatchManager {
  private phase: WatchPhase = "stopped";
  private subnet: string | null = null;
  private intervalSeconds = 30;
  private timeoutSeconds = 1;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private lastScanAt: string | null = null;
  private lastError: string | null = null;

  constructor(private readonly deps: WatchManagerDeps) {}

  status(): WatchStatus {
    return {
      phase: this.phase,
      subnet: this.subnet,
      intervalSeconds: this.intervalSeconds,
      timeoutSeconds: this.timeoutSeconds,
      lastScanAt: this.lastScanAt,
      lastError: this.lastError,
    };
  }

  get running(): boolean {
    return this.phase === "running";
  }

  start(subnet?: string, opts?: { intervalSeconds?: number; timeoutSeconds?: number }): void {
    const target = subnet ?? this.subnet;
    if (!target) throw new Error("watch requires a subnet");
    const cidr = parseCidr(target);
    if (!cidr) throw new Error(`invalid subnet: ${target}`);
    if (usableAddresses(cidr.prefix) > MAX_USABLE_ADDRESSES) {
      // Same refusal semantics as the Rust CLI, enforced before spawning.
      throw new Error(
        `subnet ${target} exceeds the safety cap (${MAX_USABLE_ADDRESSES} usable addresses); refusing to scan`,
      );
    }
    if (opts?.intervalSeconds !== undefined) {
      if (!Number.isFinite(opts.intervalSeconds) || opts.intervalSeconds < MIN_INTERVAL_S || opts.intervalSeconds > MAX_INTERVAL_S) {
        throw new Error(`interval must be between ${MIN_INTERVAL_S} and ${MAX_INTERVAL_S} seconds`);
      }
      this.intervalSeconds = opts.intervalSeconds;
    }
    if (opts?.timeoutSeconds !== undefined) {
      if (!Number.isFinite(opts.timeoutSeconds) || opts.timeoutSeconds < MIN_TIMEOUT_S || opts.timeoutSeconds > MAX_TIMEOUT_S) {
        throw new Error(`timeout must be between ${MIN_TIMEOUT_S} and ${MAX_TIMEOUT_S} seconds`);
      }
      this.timeoutSeconds = opts.timeoutSeconds;
    }

    this.subnet = target;
    this.phase = "running";
    this.lastError = null;
    this.generation++;
    this.emitStatus();
    void this.runCycle(this.generation);
  }

  pause(): void {
    if (this.phase !== "running") return;
    this.phase = "paused";
    this.clearTimer();
    this.generation++; // any in-flight cycle's continuation is abandoned below
    this.emitStatus();
  }

  resume(): void {
    if (this.phase !== "paused") return;
    this.phase = "running";
    this.generation++;
    this.emitStatus();
    void this.runCycle(this.generation);
  }

  stop(): void {
    this.phase = "stopped";
    this.clearTimer();
    this.generation++;
    // Process cancellation: kill any scan the CLI is currently running.
    this.deps.cli.cancel();
    this.emitStatus();
  }

  private clearTimer(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private async runCycle(generation: number): Promise<void> {
    if (generation !== this.generation || this.phase !== "running" || !this.subnet) return;
    try {
      const result = await this.deps.cli.discover(this.subnet, this.timeoutSeconds, this.deps.historyPath);
      if (generation !== this.generation || this.phase !== "running") return;

      const report = this.deps.store.applyScan(this.subnet, result.scanned_at, result.devices);
      this.lastScanAt = new Date().toISOString();
      this.lastError = null;
      this.deps.broadcast("scan", report);
    } catch (error) {
      if (generation !== this.generation || this.phase !== "running") return;
      this.lastError = error instanceof Error ? error.message : String(error);
      this.emitStatus();
    }

    // Schedule the next cycle regardless of outcome: transient failures must
    // not kill monitoring, and errors surface through lastError + SSE.
    this.timer = setTimeout(() => void this.runCycle(generation), this.intervalSeconds * 1000);
  }

  private emitStatus(): void {
    this.deps.broadcast("watch_state", this.status());
  }
}