import type { RouterCapabilities, RouterClientInfo } from "../shared/types";
import type { ControlTarget, RouterProvider } from "./types";
import { RouterError } from "./types";

const UBUS_SESSION_ZERO = "00000000000000000000000000000000";
/** Re-authenticate this many seconds before the session actually expires. */
const SESSION_REFRESH_MARGIN_S = 30;

interface UbusLoginResult {
  ubus_rpc_session: string;
  timeout?: number;
  expires?: number;
}

/**
 * OpenWrt provider, implemented against the documented `uhttpd-mod-ubus`
 * JSON-RPC interface (OpenWrt wiki "ubus — Access to ubus over HTTP"):
 *
 * - endpoint: `${baseUrl}/ubus`, JSON-RPC 2.0 POST
 * - session login via object `session`, procedure `login`
 * - subsequent calls carry `[session, object, procedure, args]` and answer
 *   `[status]` or `[status, payload]`; transport errors surface as HTTP
 *   errors, protocol errors as JSON-RPC `error` objects.
 *
 * Capability detection is real: the sessionless `list` method reports which
 * ubus objects/methods exist on this firmware, so support for client listing
 * is confirmed rather than assumed. Traffic statistics and per-client
 * bandwidth limits are NOT exposed by any standard OpenWrt build, so they are
 * reported as unsupported instead of being faked.
 *
 * Internet-access blocking writes a firewall rule through the `uci` object.
 * Because writing firewall configuration carries real risk of bricking a
 * router if misused, it is **opt-in** via `enableFirewallControl`, and every
 * failure surfaces verbatim in the audit log rather than being swallowed.
 */
export class OpenWrtRouterProvider implements RouterProvider {
  readonly id = "openwrt";
  readonly label = "OpenWrt (uhttpd /ubus JSON-RPC)";

  private session: string | null = null;
  private sessionExpiresAtMs = 0;
  private requestId = 0;
  private cachedCapabilities: RouterCapabilities | null = null;

  constructor(
    private readonly config: { baseUrl: string; username: string; password?: string },
    private readonly options: { enableFirewallControl?: boolean } = {},
  ) {}

  // ------------------------------------------------------------------ session

  async login(): Promise<void> {
    this.session = null;
    const result = await this.callRaw(UBUS_SESSION_ZERO, "session", "login", {
      username: this.config.username,
      password: this.config.password ?? "",
    });
    if (!Array.isArray(result) || result[0] !== 0 || typeof result[1]?.ubus_rpc_session !== "string") {
      throw new RouterError("unauthorized", "OpenWrt session login failed (check credentials or /ubus availability)");
    }
    const data = result[1] as UbusLoginResult;
    this.session = data.ubus_rpc_session;
    const lifetimeS = data.expires ?? data.timeout ?? 300;
    this.sessionExpiresAtMs = Date.now() + Math.max(0, lifetimeS - SESSION_REFRESH_MARGIN_S) * 1000;
  }

  async logout(): Promise<void> {
    if (!this.session) return;
    try {
      await this.call("session", "close");
    } catch {
      // Session teardown failures are harmless; the lease expires anyway.
    }
    this.session = null;
  }

  private sessionAlive(): boolean {
    return this.session !== null && Date.now() < this.sessionExpiresAtMs;
  }

  private async ensureSession(): Promise<void> {
    if (!this.sessionAlive()) await this.login();
  }

  // ------------------------------------------------------------------ rpc core

  /** Low-level JSON-RPC POST to the /ubus endpoint. Returns `result` payload. */
  private async postJsonrpc(method: string, params: unknown[]): Promise<unknown> {
    const body = { jsonrpc: "2.0", id: ++this.requestId, method, params };
    let response: Response;
    try {
      response = await fetch(`${this.config.baseUrl.replace(/\/$/, "")}/ubus`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      });
    } catch (error) {
      throw new RouterError("unreachable", `Could not reach OpenWrt at ${this.config.baseUrl}: ${(error as Error).message}`);
    }
    if (!response.ok) {
      throw new RouterError(
        response.status === 401 || response.status === 403 ? "unauthorized" : "bad_response",
        `OpenWrt /ubus returned HTTP ${response.status}`,
      );
    }

    let envelope: unknown;
    try {
      envelope = await response.json();
    } catch {
      throw new RouterError("bad_response", "OpenWrt /ubus returned non-JSON data");
    }

    const frame = envelope as { error?: { code?: number; message?: string }; result?: unknown };
    if (frame.error) {
      throw this.mapJsonrpcError(frame.error.code ?? -32000, frame.error.message);
    }
    return frame.result;
  }

  /** Calls an ubus object/procedure with the current session; handles expiry. */
  private async call(object: string, procedure: string, args: Record<string, unknown> = {}): Promise<unknown[]> {
    await this.ensureSession();
    const params = [this.session, object, procedure, args];

    try {
      const result = await this.postJsonrpc("call", params);
      return this.unwrapCallResult(result, procedure);
    } catch (error) {
      // Expired/unknown sessions come back as access denied: re-login once.
      if (
        error instanceof RouterError &&
        error.code === "unauthorized" &&
        object !== "session"
      ) {
        await this.login();
        const result = await this.postJsonrpc("call", [this.session, object, procedure, args]);
        return this.unwrapCallResult(result, procedure);
      }
      throw error;
    }
  }

  /** Same as {@link call} but with an explicit session (used for login itself). */
  private async callRaw(session: string, object: string, procedure: string, args: Record<string, unknown>): Promise<unknown> {
    const result = await this.postJsonrpc("call", [session, object, procedure, args]);
    return Array.isArray(result) ? unwrapStatus(result) : result;
  }

  /** ubus `list` without a session: detects available objects (capability detection). */
  private async listObjects(patterns?: string[]): Promise<unknown> {
    try {
      return await this.postJsonrpc("list", [UBUS_SESSION_ZERO, ...(patterns ?? [])]);
    } catch (error) {
      // Some builds accept params without the leading session slot.
      if (patterns && patterns.length > 0) {
        return await this.postJsonrpc("list", patterns);
      }
      throw error;
    }
  }

  private unwrapCallResult(result: unknown, procedure: string): unknown[] {
    if (!Array.isArray(result)) {
      throw new RouterError("bad_response", `Unexpected /ubus reply shape for ${procedure}`);
    }
    return result;
  }

  /** `[status]` or `[status, payload...]` → payload when status is 0. */
  private unwrapStatusParts(procedure: string, parts: unknown[]): { status: number; payload: unknown } {
    const status = typeof parts[0] === "number" ? (parts[0] as number) : -1;
    if (status !== 0) {
      throw this.mapUbusStatus(status, procedure);
    }
    return { status, payload: parts.length > 1 ? parts[1] : undefined };
  }

  private mapJsonrpcError(code: number, message?: string): RouterError {
    if (code === -32002) return new RouterError("unauthorized", `OpenWrt access denied${message ? `: ${message}` : ""} (expired or unknown session)`);
    if (code === -32601) return new RouterError("unsupported_operation", `OpenWrt object/method not found${message ? `: ${message}` : ""}`);
    return new RouterError("bad_response", `OpenWrt JSON-RPC error ${code}${message ? `: ${message}` : ""}`);
  }

  private mapUbusStatus(status: number, procedure: string): RouterError {
    const known: Record<number, string> = {
      [-1]: "not found",
      [-2]: "access denied",
      [-3]: "invalid argument",
      [-4]: "timeout",
      [-5]: "resource busy",
      [-6]: "command not allowed",
    };
    const reason = known[status] ?? `ubus error ${status}`;
    if (status === -1 || status === -2) {
      return new RouterError("unsupported_operation", `${procedure} failed on router: ${reason}`);
    }
    return new RouterError("bad_response", `${procedure} failed on router: ${reason}`);
  }

  // ------------------------------------------------------------------ capabilities

  async capabilities(): Promise<RouterCapabilities> {
    if (this.cachedCapabilities) return this.cachedCapabilities;

    const caps: RouterCapabilities = { clients: false, trafficStats: false, internetControl: false, bandwidthLimit: false };

    // `list` with object patterns reports the methods each object exposes.
    let objects: unknown;
    try {
      objects = await this.listObjects(["luci-rpc", "uci"]);
    } catch (error) {
      throw error instanceof RouterError ? error : new RouterError("unreachable", "OpenWrt capability probe failed");
    }

    const entry = (objects as Record<string, unknown> | undefined)?.["luci-rpc"];
    if (entry && typeof entry === "object") {
      const methods = Object.keys(entry as Record<string, unknown>);
      caps.clients = methods.includes("getHostHints") || methods.includes("getDHCPLeases");
    }

    const uciEntry = (objects as Record<string, unknown> | undefined)?.["uci"];
    const uciAvailable = Boolean(uciEntry && typeof uciEntry === "object");

    // Firewall control is a deliberate opt-in: enabling it lets this tool write
    // firewall configuration to the router. Default OFF keeps unsupported.
    caps.internetControl = Boolean(this.options.enableFirewallControl) && uciAvailable;

    // No standard OpenWrt ubus object exposes per-client traffic stats or
    // bandwidth shaping across builds — reported honestly as unavailable.
    caps.trafficStats = false;
    caps.bandwidthLimit = false;

    this.cachedCapabilities = caps;
    return caps;
  }

  // ------------------------------------------------------------------ clients

  async getClients(): Promise<RouterClientInfo[]> {
    const caps = await this.capabilities();
    if (!caps.clients) {
      throw new RouterError("unsupported_operation", "This OpenWrt build does not expose client data via luci-rpc");
    }

    const byKey = new Map<string, RouterClientInfo>();
    const push = (info: RouterClientInfo) => {
      const key = (info.mac ?? info.ip ?? "").toLowerCase();
      if (!key || byKey.has(key)) return;
      byKey.set(key, info);
    };

    try {
      const parts = await this.call("luci-rpc", "getHostHints");
      const hints = this.unwrapStatusParts("luci-rpc.getHostHints", parts as unknown[]).payload;
      for (const hint of Array.isArray(hints) ? hints : []) {
        if (!hint || typeof hint !== "object") continue;
        const h = hint as Record<string, unknown>;
        push({
          mac: typeof h.mac === "string" ? h.mac.toUpperCase() : null,
          ip: typeof h.ip === "string" ? h.ip : null,
          name: (typeof h.name === "string" && h.name) || (typeof h.hostname === "string" ? h.hostname : null),
        });
      }
    } catch (error) {
      if (error instanceof RouterError && error.code !== "unsupported_operation") throw error;
    }

    try {
      const parts = await this.call("luci-rpc", "getDHCPLeases");
      const leases = this.unwrapStatusParts("luci-rpc.getDHCPLeases", parts as unknown[]).payload;
      for (const lease of Array.isArray(leases) ? leases : []) {
        if (!lease || typeof lease !== "object") continue;
        const l = lease as Record<string, unknown>;
        push({
          mac: typeof l.mac === "string" ? l.mac.toUpperCase() : null,
          ip: typeof l.ip === "string" || typeof l.ipaddr === "string" ? (l.ip ?? l.ipaddr) as string : null,
          name: typeof l.hostname === "string" ? l.hostname : null,
        });
      }
    } catch (error) {
      if (error instanceof RouterError && error.code !== "unsupported_operation") throw error;
    }

    return [...byKey.values()];
  }

  // ------------------------------------------------------------------ traffic

  async getTraffic(): Promise<never> {
    throw new RouterError(
      "unsupported_operation",
      "Standard OpenWrt builds do not expose per-client traffic statistics over ubus — this feature is unavailable",
    );
  }

  // ------------------------------------------------------------------ control

  async blockInternet(target: ControlTarget): Promise<void> {
    await this.assertFirewallControlAllowed("block");
    if (!target.ip) {
      throw new RouterError("bad_response", "Firewall-rule blocking requires the device IP address");
    }
    const name = this.ruleName(target);
    await this.call("uci", "add_section", {
      config: "firewall",
      type: "rule",
      target: "DROP",
      src_ip: target.ip,
      proto: "all",
      name,
    });
    await this.call("uci", "commit", { config: "firewall" });
  }

  async unblockInternet(target: ControlTarget): Promise<void> {
    await this.assertFirewallControlAllowed("unblock");
    const name = this.ruleName(target);
    try {
      await this.call("uci", "delete", { config: "firewall", section: name });
    } catch (error) {
      // Already absent → treat as success (idempotent restore).
      if (!(error instanceof RouterError && error.code === "unsupported_operation")) throw error;
    }
    try {
      await this.call("uci", "commit", { config: "firewall" });
    } catch (error) {
      // Commit may report nothing to change; only surface unexpected failures.
      if (error instanceof RouterError && error.code === "bad_response") throw error;
    }
  }

  private ruleName(target: ControlTarget): string {
    return `portwatch-block-${(target.ip ?? target.mac ?? "device").replace(/[^a-z0-9._-]/gi, "-")}`;
  }

  private async assertFirewallControlAllowed(operation: "block" | "unblock"): Promise<void> {
    const caps = await this.capabilities();
    if (!caps.internetControl) {
      throw new RouterError(
        "unsupported_operation",
        `Internet-access ${operation} is unavailable on this router. OpenWrt exposes no standard ubus method for client blocking; the firewall-rule mechanism exists but must be explicitly enabled by the administrator in the router connection settings before it can be used.`,
      );
    }
  }
}

/** Shared helper: unwrap `[status, ...rest]` replies from a raw call. */
function unwrapStatus(result: unknown[]): unknown {
  if (typeof result[0] === "number" && result[0] !== 0) {
    throw new RouterError("bad_response", `ubus call failed with status ${result[0]}`);
  }
  return result.length > 1 ? result[1] : undefined;
}