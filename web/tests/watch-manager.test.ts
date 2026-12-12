import { afterEach, describe, expect, test } from "bun:test";
import { EngineClient } from "../src/services/engine-client";
import { WatchManager, parseCidr, usableAddresses } from "../src/services/watch-manager";
import type { DeviceStore } from "../src/services/device-store";
import type { EngineWatchStatus } from "../src/services/engine-client";
import type { ScanMergeReport } from "../src/shared/types";

/**
 * Watch-bridge checks: the manager drives nothing itself anymore — it adopts
 * the engine's resident watch state, folds new scans into the store exactly
 * once, and forwards lifecycle calls. A real EngineClient runs against a
 * mocked fetch so client and bridge are tested together.
 */

const TOKEN = "w".repeat(16);
const BASE = "http://engine.test:8787";
const realFetch = globalThis.fetch;

let calls: string[] = [];
const managers: WatchManager[] = [];

function mockEngine(statusBody: () => EngineWatchStatus | Response): void {
  calls = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (url.endsWith("/v1/watch/status")) {
      const body = statusBody();
      if (body instanceof Response) return body;
      return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (url.endsWith("/v1/watch/start")) {
      // Echo the requested parameters back, like the engine does.
      const request = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as {
        subnet?: string;
        interval_seconds?: number;
        timeout_seconds?: number;
      };
      const status = runningStatus({
        subnet: request.subnet ?? "192.168.1.0/24",
        interval_seconds: request.interval_seconds ?? 30,
        timeout_seconds: request.timeout_seconds ?? 1,
      });
      return new Response(JSON.stringify({ status }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (url.endsWith("/v1/watch/stop")) {
      return new Response(JSON.stringify({ status: { ...runningStatus(), phase: "stopped" as const, last_scan: null, last_scan_at: null } }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response(JSON.stringify({ error: { code: "not_found", message: "unknown endpoint" } }), { status: 404 });
  }) as typeof fetch;
}

function runningStatus(overrides: Partial<EngineWatchStatus> = {}): EngineWatchStatus {
  return {
    phase: "running",
    subnet: "192.168.1.0/24",
    interval_seconds: 30,
    timeout_seconds: 1,
    last_scan_at: null,
    last_error: null,
    last_scan: null,
    ...overrides,
  };
}

interface AppliedScan {
  subnet: string;
  scannedAt: string;
  count: number;
  source: string;
}

function fakeStore(applied: AppliedScan[]): DeviceStore {
  return {
    applyScan(subnet: string, scannedAt: string, scanned: unknown[], source: string): ScanMergeReport {
      applied.push({ subnet, scannedAt, count: scanned.length, source });
      return { subnet, scannedAt, total: scanned.length, added: [], newlyReachable: [], wentOffline: [], changedFields: [], alerts: [] };
    },
  } as unknown as DeviceStore;
}

function buildManager(applied: AppliedScan[], events: Array<{ type: string }>): WatchManager {
  const engine = new EngineClient({ url: BASE, token: TOKEN });
  const manager = new WatchManager({
    engine,
    store: fakeStore(applied),
    broadcast: (type) => {
      events.push({ type });
    },
    pollIntervalMs: 10,
  });
  managers.push(manager);
  return manager;
}

afterEach(() => {
  globalThis.fetch = realFetch;
  // Stop every poll loop this file created, or orphaned timers leak into
  // later tests through the shared fetch mock.
  for (const manager of managers.splice(0)) manager.detach();
});

/** Lets the poll loop run for a while (10 ms interval). */
async function settle(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

describe("CIDR guards (kept from the pre-engine bridge)", () => {
  test("parseCidr accepts valid IPv4 CIDRs and rejects the rest", () => {
    expect(parseCidr("192.168.1.0/24")).toEqual({ address: "192.168.1.0", prefix: 24 });
    expect(parseCidr("nope")).toBeNull();
    expect(parseCidr("999.1.1.0/24")).toBeNull();
    expect(parseCidr("10.0.0.0/33")).toBeNull();
  });

  test("usableAddresses matches the engine's semantics", () => {
    expect(usableAddresses(24)).toBe(256);
    expect(usableAddresses(31)).toBe(2);
    expect(usableAddresses(32)).toBe(1);
  });
});

describe("WatchManager bridge", () => {
  test("attach adopts a running engine watch and ingests its last scan once", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() =>
      runningStatus({
        last_scan_at: "2026-12-12T00:00:00Z",
        last_scan: { scanned_at: "2026-12-12T00:00:00Z", devices: [{ ip: "192.168.1.7" }] },
      }),
    );
    const manager = buildManager(applied, events);
    manager.attach();
    await settle(60); // several polls at 10 ms

    expect(manager.status().phase).toBe("running");
    expect(manager.status().lastScanAt).toBe("2026-12-12T00:00:00Z");
    // The same scan must not be re-applied on every poll.
    expect(applied).toEqual([{ subnet: "192.168.1.0/24", scannedAt: "2026-12-12T00:00:00Z", count: 1, source: "engine" }]);
    expect(events.filter((e) => e.type === "scan")).toHaveLength(1);
    expect(events.some((e) => e.type === "watch_state")).toBe(true);
  });

  test("start validates locally before calling the engine", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() => runningStatus());
    const manager = buildManager(applied, events);

    await expect(manager.start("not-a-subnet")).rejects.toThrow("invalid subnet");
    await expect(manager.start("10.0.0.0/8")).rejects.toThrow("safety cap");
    expect(calls).toHaveLength(0); // nothing reached the engine
  });

  test("start forwards the full parameter triple and adopts the engine status", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() => runningStatus());
    const manager = buildManager(applied, events);
    await manager.start("192.168.1.0/24", { intervalSeconds: 5, timeoutSeconds: 2 });

    const startCall = calls.find((c) => c.includes("/v1/watch/start"));
    expect(startCall).toBeDefined();
    expect(manager.status().phase).toBe("running");
    expect(manager.status().subnet).toBe("192.168.1.0/24");
    expect(manager.status().intervalSeconds).toBe(5);
    expect(manager.status().timeoutSeconds).toBe(2);
  });

  test("stop forwards to the engine and adopts the stopped status", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() => runningStatus());
    const manager = buildManager(applied, events);
    await manager.start("192.168.1.0/24");
    await manager.stop();

    expect(calls.some((c) => c.includes("POST") && c.includes("/v1/watch/stop"))).toBe(true);
    expect(manager.status().phase).toBe("stopped");
    expect(manager.running).toBe(false);
  });

  test("detach stops polling and leaves the engine watch alone", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() => runningStatus());
    const manager = buildManager(applied, events);
    manager.attach();
    await settle(30);
    const callsBefore = calls.length;
    manager.detach();
    await settle(40);
    // No further polls, and in particular no lifecycle call to the engine.
    expect(calls.length).toBe(callsBefore);
    expect(calls.some((c) => c.includes("/v1/watch/stop"))).toBe(false);
  });

  test("poll failures surface as lastError instead of crashing or faking progress", async () => {
    const applied: AppliedScan[] = [];
    const events: Array<{ type: string }> = [];
    mockEngine(() => new Response(JSON.stringify({ error: { code: "scan_failed", message: "boom" } }), { status: 500 }));
    const manager = buildManager(applied, events);
    manager.attach();
    await settle(40);

    expect(manager.status().phase).toBe("stopped"); // last known state, not "running"
    expect(manager.status().lastError).toContain("boom");
    expect(applied).toHaveLength(0);
  });
});