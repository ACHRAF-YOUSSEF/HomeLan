import type { DiscoverResult, NetworkInfo, PortScanRequest, PortScanResult } from "../shared/types";

/**
 * HTTP client for the homelan-engine command API (crates/homelan-engine).
 *
 * The engine mirrors the CLI's `--json` contracts, so the wire shapes in
 * shared/types.ts carry over unchanged; only the transport moved from
 * Bun.spawn to fetch. The engine never persists anything — durability is
 * owned by the SQLite-backed device store on this side.
 *
 * Fail-closed by construction: the client counts as configured only when a
 * well-formed HOMELAN_ENGINE_URL and a token of at least
 * {@link MIN_ENGINE_TOKEN_LEN} characters are present. There is no
 * auto-discovery and no default address; an unconfigured or unreachable
 * engine surfaces as an honest error, never as fake data.
 */

/** Minimum bearer-token length; matches the engine's own startup floor. */
export const MIN_ENGINE_TOKEN_LEN = 16;

/** Per-request deadlines. /v1/scan can legitimately run for minutes on a
 * large subnet — the old CLI safety cap was 120 s, and the engine's 10 s
 * read deadline covers only its request-read phase. */
const DEFAULT_TIMEOUT_MS = 15_000;
const SCAN_TIMEOUT_MS = 120_000;
const PROBE_TIMEOUT_MS = 3_000;

/** Why an engine call failed — drives the HTTP mapping in routes/http.ts. */
export type EngineErrorKind = "unconfigured" | "unreachable" | "http" | "malformed";

export class EngineError extends Error {
  constructor(
    message: string,
    public readonly kind: EngineErrorKind,
    public readonly status?: number,
    public readonly engineCode?: string,
  ) {
    super(message);
    this.name = "EngineError";
  }
}

/** GET /v1/health. */
export interface EngineHealth {
  status: string;
  version: string;
  uptime_seconds: number;
}

/** Engine watch snapshot — flat snake_case, see crates/homelan-engine/src/watch.rs. */
export interface EngineWatchStatus {
  phase: "stopped" | "running" | "paused";
  subnet: string | null;
  interval_seconds: number;
  timeout_seconds: number;
  last_scan_at: string | null;
  last_error: string | null;
  last_scan: {
    scanned_at: string;
    devices: Array<{
      ip: string;
      hostname?: string | null;
      mac?: string | null;
      vendor?: string | null;
      mac_local?: boolean;
    }>;
  } | null;
}

/** Engine capture snapshot — flat snake_case, see crates/homelan-engine/src/capture.rs. */
export interface EngineCaptureStatus {
  running: boolean;
  interface: string | null;
  started_at: string | null;
  frames_seen: number;
  frames_dropped: number;
  parse_errors: number;
  flows: number;
  flows_evicted: number;
  max_flows: number;
  /** §18 visibility limits, verbatim from the engine — always present. */
  visibility_note: string;
}

/** One aggregated engine flow (wire shape of GET /v1/flows entries). */
export interface EngineFlow {
  src_ip: string;
  dst_ip: string;
  proto: string; // tcp, udp, icmp, ip/N
  src_port: number | null;
  dst_port: number | null;
  /** Port-based guess by the engine; null when unknown — never authoritative. */
  service: string | null;
  bytes: number;
  packets: number;
  first_at: string;
  last_at: string;
  direction: "out" | "in" | "segment";
  capture_source: string;
}

/** Response envelope of GET /v1/flows. */
export interface EngineFlowsResponse {
  flows: EngineFlow[];
  count: number;
  visibility_note: string;
}

/**
 * One anomaly finding from the engine's capture session (Phase 5, commit X
 * on the Rust side). Every finding is a heuristic suspicion carrying a
 * confidence label — the engine never claims a confirmed attack — and the
 * §18 visibility note travels with the response, since what the detectors
 * can see is bounded by what the capture can see.
 */
export interface EngineAnomaly {
  /** Stable dedup key (`ip_conflict:<ip>` / `rogue_dhcp:<ip>`). */
  key: string;
  kind: "ip_conflict" | "rogue_dhcp";
  summary: string;
  detail: string;
  confidence: "low" | "medium" | "high";
  /** RFC3339; `first_at` is when the finding was raised, not first binding. */
  first_at: string;
  last_at: string;
  /** How many times the finding re-fired since `first_at`. */
  count: number;
  evidence: EngineAnomalyEvidence;
}

/**
 * Evidence payloads, keyed by kind: ip_conflict carries {ip, mac_a, mac_b};
 * rogue_dhcp carries {assigned_ip, server_mac_a, server_mac_b, client_mac}.
 * Both carry observed_via ("engine_capture"). Fields are optional because
 * the two kinds carry disjoint sets; readers pick the fields their kind has.
 */
export interface EngineAnomalyEvidence {
  ip?: string;
  mac_a?: string;
  mac_b?: string;
  assigned_ip?: string;
  server_mac_a?: string;
  server_mac_b?: string;
  client_mac?: string;
  observed_via?: string;
}

/** Response envelope of GET /v1/anomalies. */
export interface EngineAnomaliesResponse {
  anomalies: EngineAnomaly[];
  count: number;
  visibility_note: string;
}

export class EngineClient {
  private readonly baseUrl: string | null;
  private readonly token: string | null;
  /** True only with a well-formed URL and an adequately long token. */
  readonly configured: boolean;

  constructor(opts: { url?: string | null; token?: string | null } = {}) {
    const url = opts.url?.trim() ?? "";
    const token = opts.token?.trim() ?? "";
    const usable = /^https?:\/\/\S+$/i.test(url) && token.length >= MIN_ENGINE_TOKEN_LEN;
    this.baseUrl = usable ? url.replace(/\/+$/, "") : null;
    this.token = usable ? token : null;
    this.configured = usable;
  }

  /**
   * One JSON round trip. The engine accepts one request per connection with
   * `Connection: close` and Content-Length bodies only — exactly what fetch
   * sends for a string body, so no special handling is needed.
   */
  private async request<T>(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  ): Promise<T> {
    if (!this.configured || this.baseUrl === null || this.token === null) {
      throw new EngineError(
        "engine is not configured — set HOMELAN_ENGINE_URL and HOMELAN_ENGINE_TOKEN (at least 16 characters) for the dashboard",
        "unconfigured",
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.token}`,
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
    } catch (error) {
      const reason = controller.signal.aborted
        ? `timed out after ${timeoutMs} ms`
        : error instanceof Error
          ? error.message
          : String(error);
      throw new EngineError(`engine at ${this.baseUrl} is unreachable (${reason})`, "unreachable");
    } finally {
      clearTimeout(timer);
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new EngineError(`engine returned a non-JSON response (HTTP ${response.status})`, "malformed", response.status);
    }

    if (!response.ok) {
      const envelope = (payload as { error?: { code?: unknown; message?: unknown } } | null)?.error;
      const message = typeof envelope?.message === "string" ? envelope.message : `engine responded HTTP ${response.status}`;
      throw new EngineError(message, "http", response.status, typeof envelope?.code === "string" ? envelope.code : undefined);
    }
    return payload as T;
  }

  // -----------------------------------------------------------------------
  // endpoints
  // -----------------------------------------------------------------------

  /** Liveness probe (GET /v1/health); short deadline, never blocks a route. */
  async health(): Promise<EngineHealth> {
    return this.request("GET", "/v1/health", undefined, PROBE_TIMEOUT_MS);
  }

  /**
   * Host networking facts (GET /v1/interfaces), mapped to the shared shape.
   * The engine emits `local_ip` (snake_case, like the CLI); the dashboard's
   * NetworkInfo type speaks camelCase, so the mapping happens here.
   */
  async info(): Promise<NetworkInfo> {
    const raw = await this.request<{
      local_ip?: string | null;
      gateway?: { address: string; interface: string } | null;
      interfaces: Array<{ name: string; address: string; netmask?: string | null }>;
    }>("GET", "/v1/interfaces", undefined, PROBE_TIMEOUT_MS);
    return {
      localIp: raw.local_ip ?? null,
      gateway: raw.gateway ?? null,
      interfaces: raw.interfaces ?? [],
    };
  }

  /**
   * One discovery sweep (POST /v1/scan). The response deliberately has no
   * `changes_since_previous_scan` field: the engine never persists, and the
   * API backend derives diffs from SQLite.
   */
  async discover(subnet: string, timeoutSeconds: number): Promise<DiscoverResult> {
    return this.request("POST", "/v1/scan", { subnet, timeout_seconds: timeoutSeconds }, SCAN_TIMEOUT_MS);
  }

  /** One host/port scan (POST /v1/ports); the engine takes a comma list. */
  async ports(request: PortScanRequest): Promise<PortScanResult> {
    const ports = [...new Set(request.ports)].join(",");
    const body: Record<string, unknown> = { host: request.host, ports };
    if (request.timeoutSeconds !== undefined) body.timeout_seconds = request.timeoutSeconds;
    return this.request("POST", "/v1/ports", body, SCAN_TIMEOUT_MS);
  }

  /** Current engine watch state (GET /v1/watch/status). */
  async watchStatus(): Promise<EngineWatchStatus> {
    return this.request("GET", "/v1/watch/status", undefined, PROBE_TIMEOUT_MS);
  }

  /** POST /v1/watch/start — omitted fields keep the engine's stored values. */
  async watchStart(opts: { subnet?: string; intervalSeconds?: number; timeoutSeconds?: number }): Promise<EngineWatchStatus> {
    const body: Record<string, unknown> = {};
    if (opts.subnet !== undefined) body.subnet = opts.subnet;
    if (opts.intervalSeconds !== undefined) body.interval_seconds = opts.intervalSeconds;
    if (opts.timeoutSeconds !== undefined) body.timeout_seconds = opts.timeoutSeconds;
    return this.unwrapWatchStatus("POST", "/v1/watch/start", body);
  }

  async watchPause(): Promise<EngineWatchStatus> {
    return this.unwrapWatchStatus("POST", "/v1/watch/pause", {});
  }

  async watchResume(): Promise<EngineWatchStatus> {
    return this.unwrapWatchStatus("POST", "/v1/watch/resume", {});
  }

  async watchStop(): Promise<EngineWatchStatus> {
    return this.unwrapWatchStatus("POST", "/v1/watch/stop", {});
  }

  /** Watch lifecycle endpoints answer `{ "status": ... }`. */
  private async unwrapWatchStatus(
    method: "POST",
    path: string,
    body: Record<string, unknown>,
  ): Promise<EngineWatchStatus> {
    const envelope = await this.request<{ status: EngineWatchStatus }>(method, path, body);
    return envelope.status;
  }

  // -----------------------------------------------------------------------
  // capture endpoints (Phase 4)
  // -----------------------------------------------------------------------

  /** Current engine capture state (GET /v1/capture/status). */
  async captureStatus(): Promise<EngineCaptureStatus> {
    const envelope = await this.request<{ status: EngineCaptureStatus }>(
      "GET",
      "/v1/capture/status",
      undefined,
      PROBE_TIMEOUT_MS,
    );
    return envelope.status;
  }

  /**
   * POST /v1/capture/start — empty body captures on the default interface.
   * Fails honestly (EngineError, kind "http", code capture_failed) on an
   * unknown interface or a missing CAP_NET_RAW; nothing is faked.
   */
  async captureStart(interfaceName?: string): Promise<EngineCaptureStatus> {
    const body = interfaceName ? { interface: interfaceName } : {};
    const envelope = await this.request<{ status: EngineCaptureStatus }>(
      "POST",
      "/v1/capture/start",
      body,
    );
    return envelope.status;
  }

  /** POST /v1/capture/stop — 400 (EngineError) when no session is running. */
  async captureStop(): Promise<EngineCaptureStatus> {
    const envelope = await this.request<{ status: EngineCaptureStatus }>(
      "POST",
      "/v1/capture/stop",
      {},
    );
    return envelope.status;
  }

  /**
   * Aggregate flows from the running capture (GET /v1/flows). The engine
   * caps `limit` at 5000 and validates `since`; the mirror pulls the full
   * window it can hold each tick.
   */
  async flows(limit = 5000): Promise<EngineFlowsResponse> {
    return this.request<EngineFlowsResponse>("GET", `/v1/flows?limit=${limit}`);
  }

  /**
   * Anomaly findings from the current capture session (GET /v1/anomalies,
   * Phase 5). The security loop polls this and folds findings into the
   * alert model; the engine's ring is per-session and never persists, so
   * the loop's alerts (SQLite) are what survive a restart.
   */
  async anomalies(): Promise<EngineAnomaliesResponse> {
    return this.request<EngineAnomaliesResponse>("GET", "/v1/anomalies");
  }
}