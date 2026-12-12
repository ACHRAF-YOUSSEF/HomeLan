import type { WatchPhase, WatchStatus } from "../shared/types";
import type { DeviceStore } from "./device-store";
import type { EngineClient, EngineWatchStatus } from "./engine-client";

export const MIN_INTERVAL_S = 0.5;
export const MAX_INTERVAL_S = 3_600;
export const MIN_TIMEOUT_S = 0.05;
export const MAX_TIMEOUT_S = 60;
/** Mirrors the engine's guard: refuse blocks bigger than this before asking. */
const MAX_USABLE_ADDRESSES = 65_536;
/** How often the bridge re-reads the engine's watch state. 1 s keeps the
 *  dashboard live without meaningfully loading a LAN service. */
const DEFAULT_POLL_INTERVAL_MS = 1_000;

export interface WatchManagerDeps {
  engine: EngineClient;
  store: DeviceStore;
  broadcast: (type: "scan" | "watch_state", payload: unknown) => void;
  /** Test hook: shorter poll interval so tests do not wait a full second. */
  pollIntervalMs?: number;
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

/** Usable-address count with the same semantics as the engine's guard. */
export function usableAddresses(prefix: number): number {
  return prefix >= 32 ? (prefix === 31 ? 2 : 1) : 2 ** (32 - prefix);
}

/**
 * Bridge between the dashboard and the engine's resident watch scheduler.
 *
 * The engine owns the scan loop now — it survives dashboard restarts by
 * design — so this class no longer drives scans itself. Its jobs:
 *  - forward start/pause/resume/stop to the engine API;
 *  - poll /v1/watch/status and adopt the engine's phase/parameters verbatim;
 *  - fold each *new* engine scan into the SQLite-backed store exactly once
 *    (deduped by `${subnet}|${scanned_at}`), broadcasting merge reports;
 *  - surface engine failures honestly through lastError instead of faking
 *    progress.
 *
 * A poll generation counter makes detach()/re-attach races safe against
 * in-flight poll continuations.
 */
export class WatchManager {
  private phase: WatchPhase = "stopped";
  private subnet: string | null = null;
  private intervalSeconds = 30;
  private timeoutSeconds = 1;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private pollGeneration = 0;
  private detached = false;
  private lastScanAt: string | null = null;
  private lastError: string | null = null;
  /** Dedupe key of the engine scan already folded into the store. */
  private appliedScanKey: string | null = null;
  /** Signature of the last broadcast status; suppresses per-poll noise. */
  private lastEmittedSignature: string | null = null;

  private readonly pollIntervalMs: number;

  constructor(private readonly deps: WatchManagerDeps) {
    this.pollIntervalMs = deps.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  }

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

  /**
   * Starts (or restarts) the status-polling loop. Called once at dashboard
   * startup; the first poll adopts whatever the engine's watch is already
   * doing, so a resident engine watch is picked up after a dashboard restart.
   */
  attach(): void {
    if (this.detached) return;
    this.schedulePoll();
  }

  /**
   * Shuts the bridge down without touching the engine: polling stops, but a
   * running engine watch keeps running. Used on SIGTERM — the watch is meant
   * to outlive the dashboard.
   */
  detach(): void {
    this.detached = true;
    this.pollGeneration++;
    this.clearTimer();
  }

  async start(subnet?: string, opts?: { intervalSeconds?: number; timeoutSeconds?: number }): Promise<void> {
    const target = subnet ?? this.subnet;
    if (!target) throw new Error("watch requires a subnet");
    const cidr = parseCidr(target);
    if (!cidr) throw new Error(`invalid subnet: ${target}`);
    if (usableAddresses(cidr.prefix) > MAX_USABLE_ADDRESSES) {
      // Same refusal semantics as the engine, enforced before the round trip.
      throw new Error(
        `subnet ${target} exceeds the safety cap (${MAX_USABLE_ADDRESSES} usable addresses); refusing to scan`,
      );
    }
    // Local bounds mirror the engine's so refusals surface instantly; the
    // engine re-validates (defence in depth).
    const intervalSeconds = opts?.intervalSeconds ?? this.intervalSeconds;
    const timeoutSeconds = opts?.timeoutSeconds ?? this.timeoutSeconds;
    if (!Number.isFinite(intervalSeconds) || intervalSeconds < MIN_INTERVAL_S || intervalSeconds > MAX_INTERVAL_S) {
      throw new Error(`interval must be between ${MIN_INTERVAL_S} and ${MAX_INTERVAL_S} seconds`);
    }
    if (!Number.isFinite(timeoutSeconds) || timeoutSeconds < MIN_TIMEOUT_S || timeoutSeconds > MAX_TIMEOUT_S) {
      throw new Error(`timeout must be between ${MIN_TIMEOUT_S} and ${MAX_TIMEOUT_S} seconds`);
    }

    // Always send the full triple so a start without arguments keeps the
    // previous configuration (the engine treats omitted fields as defaults).
    const status = await this.deps.engine.watchStart({ subnet: target, intervalSeconds, timeoutSeconds });
    this.applyEngineStatus(status);
  }

  async pause(): Promise<void> {
    this.applyEngineStatus(await this.deps.engine.watchPause());
  }

  async resume(): Promise<void> {
    this.applyEngineStatus(await this.deps.engine.watchResume());
  }

  async stop(): Promise<void> {
    this.applyEngineStatus(await this.deps.engine.watchStop());
  }

  // -----------------------------------------------------------------------
  // polling
  // -----------------------------------------------------------------------

  private schedulePoll(): void {
    this.clearTimer();
    const generation = ++this.pollGeneration;
    const loop = async (): Promise<void> => {
      if (this.detached || generation !== this.pollGeneration) return;
      await this.pollOnce();
      if (this.detached || generation !== this.pollGeneration) return;
      this.timer = setTimeout(() => void loop(), this.pollIntervalMs);
    };
    void loop();
  }

  private async pollOnce(): Promise<void> {
    try {
      this.applyEngineStatus(await this.deps.engine.watchStatus());
    } catch (error) {
      // Honest failure state: the last known phase stays visible and the
      // error explains why nothing is updating. Never fake progress.
      this.lastError = error instanceof Error ? error.message : String(error);
      this.emitStatus();
    }
  }

  /** Adopts the engine's snapshot verbatim, then ingests any new scan. */
  private applyEngineStatus(status: EngineWatchStatus): void {
    this.phase = status.phase;
    this.subnet = status.subnet;
    this.intervalSeconds = status.interval_seconds;
    this.timeoutSeconds = status.timeout_seconds;
    this.lastScanAt = status.last_scan_at;
    this.lastError = status.last_error;
    this.ingestLastScan(status);
    this.emitStatus();
  }

  /** Folds the engine's newest scan into the store exactly once. */
  private ingestLastScan(status: EngineWatchStatus): void {
    const scan = status.last_scan;
    if (!scan || status.subnet === null) return;
    const key = `${status.subnet}|${scan.scanned_at}`;
    if (key === this.appliedScanKey) return;
    this.appliedScanKey = key;
    const report = this.deps.store.applyScan(status.subnet, scan.scanned_at, scan.devices, "engine");
    this.deps.broadcast("scan", report);
  }

  private clearTimer(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private emitStatus(): void {
    const signature = JSON.stringify(this.status());
    if (signature === this.lastEmittedSignature) return;
    this.lastEmittedSignature = signature;
    this.deps.broadcast("watch_state", this.status());
  }
}