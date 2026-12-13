import { randomUUID } from "node:crypto";
import type { DiagnosticCheck, RouterCapabilities, RouterClientInfo, RouterDiagnosticsReport, RouterFingerprint, TrafficSample } from "../shared/types";
import type { AccessStateSnapshot, ControlTarget, RouterProvider } from "./types";
import { RouterError } from "./types";
import { TpLinkEncryptor } from "./tp-link/encryptor";
import { LuciClient, TransportError } from "./tp-link/luci-client";
import { sha256Hex } from "./tp-link/crypto";

/**
 * TP-Link Archer provider (AX1500 family; validated against a live Archer AX12
 * running firmware `AX12v1_1.10.2_2026-06-18`, `ui-type=svr`).
 *
 * Everything in this file comes from two sources only:
 * 1. the router's own served web UI bundle (chunks crawled and analysed under
 *    /tmp/opencode/tpjs — see class docs for the exact minified symbols), and
 * 2. live read-only probes of the device. No endpoint or field name here is
 *    guessed from third-party documentation; anything that could not be
 *    verified on real hardware is reported as `needs_testing` and kept behind
 *    an explicit opt-in flag rather than simulated.
 *
 * Security notes:
 * - Credentials never leave this module's memory except the encrypted handshake.
 * - The local login hash seed is SHA256("admin" + password) — the firmware
 *   hardcodes the literal `admin` account prefix (`Fn()` in the login chunk),
 *   so `username` config is informational only for this provider.
 * - Destructive writes (blacklist insert/remove, mode switches) are gated by
 *   `enableAccessControl`, which mirrors the persisted
 *   `RouterConfig.enableFirewallControl` opt-in. Enabling access control or
 *   switching modes via API is intentionally NOT implemented: the firmware's
 *   exact write shapes for those forms were not observable, and toggling them
 *   can lock out legitimate users — the router UI must do it instead.
 */

/** Pre-auth endpoints used by this provider (all in the firmware whitelist). */
const EP = {
  auth: "/login?form=auth",
  deviceInfo: "/login?form=get_deviceInfo",
  checkInternet: "/login?form=check_internet",
  passwordState: "/login?form=password",
  login: "/login?form=login",
  logout: "/admin/system?form=logout",
  fingerprintPage: "/webpages/index.html",
} as const;

/** Authenticated endpoints whose exact shapes are verified only by probing. */
const AUTH_EP = {
  dhcpClients: "/admin/dhcps?form=client",
  imbClients: "/admin/imb?form=client_list",
  accessMode: "/admin/access_control?form=mode",
  blackList: "/admin/access_control?form=black_list",
  enable: "/admin/access_control?form=enable",
} as const;

export interface TpLinkArcherOptions {
  baseUrl: string;
  username: string;
  password?: string;
  /** Write-side opt-in (maps to RouterConfig.enableFirewallControl). */
  enableAccessControl?: boolean;
  /** Override for diagnostics-only sessions; never persisted by this class. */
  passwordOverride?: string;
}

interface AuthSession {
  seq: number;
  nHex: string;
  eHex: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function pickString(...candidates: Array<unknown>): string | null {
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim() !== "") return candidate;
  }
  return null;
}

function pickNumber(...candidates: Array<unknown>): number | null {
  for (const candidate of candidates) {
    if (typeof candidate === "number" && Number.isFinite(candidate)) return candidate;
  }
  return null;
}

export class TpLinkArcherProvider implements RouterProvider {
  readonly id = "tplink";
  readonly label = "TP-Link Archer";

  private readonly client: LuciClient;
  private readonly encryptor = new TpLinkEncryptor();
  private options: TpLinkArcherOptions;
  private token = "";
  private session: AuthSession | null = null;
  private cachedCapabilities: RouterCapabilities | null = null;
  private fingerprintCache: RouterFingerprint | null = null;

  constructor(options: TpLinkArcherOptions) {
    this.options = options;
    this.client = new LuciClient(options.baseUrl, this.encryptor);
  }

  // ------------------------------------------------------------------ session

  get isAuthenticated(): boolean {
    return this.token !== "";
  }

  private password(): string | undefined {
    return this.options.passwordOverride ?? this.options.password;
  }

  /** Performs the full encrypted handshake. Throws RouterError on failure. */
  async login(password?: string): Promise<void> {
    const pw = password ?? this.password();
    if (!pw) {
      throw new RouterError("unauthorized", "TP-Link Archer login requires the router administrator password");
    }

    let handshake: AuthSession;
    try {
      const res = await this.client.post(EP.auth, { operation: "read" });
      const data = asRecord(res.payload) && asRecord((res.payload as Record<string, unknown>).data)
        ? asRecord((res.payload as Record<string, unknown>).data)
        : asRecord(res.payload);
      const seq = data ? pickNumber(data.seq ?? (data.data as Record<string, unknown> | undefined)?.seq) : null;
      const key = data && Array.isArray(data.key) ? (data.key as unknown[]) : data && Array.isArray((data.data as Record<string, unknown>)?.key) ? ((data.data as Record<string, unknown>).key as unknown[]) : null;
      if (!seq || !key || key.length < 2 || typeof key[0] !== "string") {
        throw new RouterError("bad_response", "unexpected /login?form=auth response (no seq/key)");
      }
      handshake = { seq, nHex: String(key[0]), eHex: String(key[1]) };
    } catch (error) {
      throw this.mapTransport(error, "handshake (login?form=auth) failed");
    }

    // Firmware Fn(): local login hash seed is SHA256("admin" + password).
    const hash = sha256Hex(`admin${pw}`);
    this.encryptor.init(hash, handshake.seq, handshake.nHex, handshake.eHex);

    let stok: string | null;
    try {
      const res = await this.client.post(EP.login, { password: pw, operation: "login", confirm: true }, { withAesKey: true });
      if (res.httpStatus === 403) {
        throw new RouterError("unauthorized", "router rejected the login request (HTTP 403)");
      }
      const inner = asRecord(res.payload) ?? asRecord(res.envelope);
      stok = pickString(inner?.stok, inner?.token, asRecord(inner?.data)?.stok, asRecord(inner?.data)?.token);
      if (!stok) {
        const errorCode = readErrorCode(inner) || readErrorCode(asRecord(res.envelope));
        throw new RouterError(
          "unauthorized",
          `login failed${errorCode ? ` (router code: ${errorCode})` : ""} — check the administrator password and whether vercode/one-time-code login is enabled on this unit`,
        );
      }
    } catch (error) {
      throw this.mapTransport(error, "encrypted login (form=login) failed");
    }

    this.token = stok;
    this.session = handshake;
    this.encryptor.setAuthenticated(true);
    this.client.setToken(stok);
  }

  private mapTransport(error: unknown, context: string): RouterError {
    if (error instanceof TransportError) {
      return error.kind === "unreachable" ? new RouterError("unreachable", `${context}: ${error.message}`) : new RouterError("bad_response", `${context}: ${error.message}`);
    }
    throw error;
  }

  /** Best-effort session teardown; failures are non-fatal. */
  async logout(): Promise<void> {
    if (!this.token) return;
    try {
      await this.client.post(EP.logout, {}, {});
    } catch {
      // non-fatal by contract
    }
    this.resetSession();
  }

  private resetSession(): void {
    this.token = "";
    this.session = null;
    this.encryptor.setAuthenticated(false);
    this.client.setToken("");
    this.cachedCapabilities = null;
  }

  /** Re-authenticates transparently once if the session died mid-operation. */
  private async ensureSession(): Promise<void> {
    if (this.token) return;
    await this.login();
  }

  // ------------------------------------------------------------------ capabilities

  async capabilities(): Promise<RouterCapabilities> {
    if (this.cachedCapabilities) return this.cachedCapabilities;
    await this.ensureSession();

    const caps: RouterCapabilities = { clients: false, trafficStats: false, internetControl: false, bandwidthLimit: false };

    // Client discovery: a successful read of either endpoint proves the data
    // exists on this firmware (field-level shape still reported as needs_testing).
    for (const endpoint of [AUTH_EP.dhcpClients, AUTH_EP.imbClients]) {
      try {
        const res = await this.authPost(endpoint, { operation: "read" });
        if (res && extractClientRows(res) !== null) {
          caps.clients = true;
          break;
        }
      } catch {
        // try the next endpoint
      }
    }

    // Internet control: read side must work AND the operator must opt in. The
    // firmware also requires access-control mode to already be "black"; that
    // precondition is checked at write time, not silently changed here.
    if (this.options.enableAccessControl) {
      try {
        const res = await this.authPost(AUTH_EP.accessMode, { operation: "read" });
        if (res !== null) caps.internetControl = true;
      } catch {
        // stay false — honest "not detected"
      }
    }

    // No per-client traffic source is exposed by these firmwares over the
    // management interface we verified. Bandwidth limiting endpoints exist
    // in the bundle but were not probed (write-capable) — both stay false.
    caps.trafficStats = false;
    caps.bandwidthLimit = false;

    this.cachedCapabilities = caps;
    return caps;
  }

  private async authPost(path: string, fields: Record<string, unknown>): Promise<unknown | null> {
    await this.ensureSession();
    try {
      const res = await this.client.post(path, fields);
      if (res.sessionExpired) {
        this.resetSession();
        await this.login();
        const retry = await this.client.post(path, fields);
        return retry.payload;
      }
      if (res.httpStatus === 401 || res.httpStatus === 403) {
        throw new RouterError("unauthorized", `access denied by router (HTTP ${res.httpStatus}) on ${path}`);
      }
      return res.payload ?? res.envelope;
    } catch (error) {
      if (error instanceof TransportError) throw this.mapTransport(error, `${path} failed`);
      throw error;
    }
  }

  // ------------------------------------------------------------------ clients

  async getClients(): Promise<RouterClientInfo[]> {
    const raw = await this.authPost(AUTH_EP.dhcpClients, { operation: "read" });
    const rows = extractClientRows(raw);
    if (!rows) {
      throw new RouterError("bad_response", `client list endpoint (${AUTH_EP.dhcpClients}) returned an unexpected shape — run diagnostics to inspect`);
    }

    const byKey = new Map<string, RouterClientInfo>();
    for (const row of rows) {
      const info: RouterClientInfo = {
        ip: pickString(row.ipaddr, row.ip, row.hostIp, row.lanIp),
        mac: normalizeMac(pickString(row.mac, row.macAddress, row.hwAddr)),
        name: pickString(row.hostName, row.name, row.hostname, row.deviceName),
        online: toBooleanOrNull(row.online ?? row.status ?? row.isConnected),
        connection: connectionLabel(pickString(row.connType, row.connectionType, row.connectType)),
      };
      if (!info.ip && !info.mac) continue;
      const key = (info.mac ?? info.ip ?? "").toLowerCase();
      if (!byKey.has(key)) byKey.set(key, info);
    }
    return [...byKey.values()];
  }

  async getTraffic(): Promise<never> {
    throw new RouterError(
      "unsupported_operation",
      "This TP-Link firmware does not expose per-client traffic statistics through any management interface we could verify — unavailable",
    );
  }

  // ------------------------------------------------------------------ control (blacklist)

  async blockInternet(target: ControlTarget): Promise<void> {
    await this.assertWritable("block");
    await this.upsertBlacklistEntry(target);
  }

  async unblockInternet(target: ControlTarget): Promise<void> {
    await this.assertWritable("unblock");
    await this.removeFromBlacklist(target);
  }

  /**
   * Read-back of the current access-control state for the staged write
   * workflow (commit AD): the access-control mode plus every blacklist entry,
   * as the router reports them right now. Used to verify a write after the
   * fact and to decide whether a rollback is warranted. Read-only — this
   * never probes or mutates the write path.
   */
  async readAccessState(): Promise<AccessStateSnapshot> {
    await this.ensureSession();
    const [mode, entries] = await Promise.all([this.currentAccessMode(), this.loadBlacklist()]);
    return {
      mode,
      entries: entries.map((entry) => ({
        mac: pickString(entry.mac, entry.macAddress),
        ip: pickString(entry.ipaddr, entry.ip),
      })),
    };
  }

  private async assertWritable(operation: "block" | "unblock"): Promise<void> {
    if (!this.options.enableAccessControl) {
      throw new RouterError(
        "unsupported_operation",
        `internet-access ${operation} is disabled: TP-Link blacklist writes require the explicit router-write opt-in (enableFirewallControl) in the connection settings, after diagnostics confirm read access`,
      );
    }
    await this.ensureSession();
  }

  /** Loads the current blacklist; throws when the read itself fails. */
  private async loadBlacklist(): Promise<Array<Record<string, unknown>>> {
    const raw = await this.authPost(AUTH_EP.blackList, { operation: "load" });
    const rows = extractClientRows(raw) ?? [];
    if (!Array.isArray(rows)) {
      throw new RouterError("bad_response", `blacklist endpoint returned an unexpected shape`);
    }
    return rows.map((row) => (asRecord(row) ?? {}));
  }

  private async upsertBlacklistEntry(target: ControlTarget): Promise<void> {
    const mode = await this.currentAccessMode();
    if (mode !== "black") {
      throw new RouterError(
        "unsupported_operation",
        `access control is currently in '${mode ?? "unknown"}' mode — switch it to blacklist (block-list) mode on the router first; PortWatch will not change access-control mode by itself`,
      );
    }

    const entries = await this.loadBlacklist();
    const existing = entries.find((entry) => targetMatches(entry, target));
    if (existing) return; // idempotent: already blacklisted

    const rule = {
      name: pickString(target.name, target.mac ? `device-${target.mac}` : "device")?.slice(0, 32) ?? "portwatch-device",
      deviceType: "HOST",
      mac: normalizeMac(target.mac),
      ipaddr: target.ip ?? "",
      host: "HOST",
      conn_type: "wired",
      key: randomUUID().replace(/-/g, ""),
    };

    const res = await this.client.post(AUTH_EP.blackList, { operation: "insert", new: JSON.stringify(rule), index: 0 });
    if (res.httpStatus !== 200 || res.sessionExpired) {
      throw new RouterError("bad_response", `blacklist insert failed (HTTP ${res.httpStatus}${res.sessionExpired ? ", session expired" : ""})`);
    }
  }

  private async removeFromBlacklist(target: ControlTarget): Promise<void> {
    const entries = await this.loadBlacklist();
    const index = entries.findIndex((entry) => targetMatches(entry, target));
    if (index === -1) return; // idempotent: not on the blacklist anymore

    const entry = entries[index] as Record<string, unknown>;
    const key = pickString(entry.key);
    if (!key) {
      throw new RouterError("bad_response", "blacklist entry has no removable key");
    }
    const res = await this.client.post(AUTH_EP.blackList, { operation: "remove", key, index });
    if (res.httpStatus !== 200 || res.sessionExpired) {
      throw new RouterError("bad_response", `blacklist remove failed (HTTP ${res.httpStatus}${res.sessionExpired ? ", session expired" : ""})`);
    }
  }

  private async currentAccessMode(): Promise<"white" | "black" | null> {
    try {
      const raw = await this.authPost(AUTH_EP.accessMode, { operation: "read" });
      const outer = asRecord(raw);
      if (!outer) return null;
      const inner = asRecord(outer.data) ?? outer;
      const mode = pickString(inner.access_mode, inner.mode);
      return mode === "white" || mode === "black" ? mode : null;
    } catch {
      return null;
    }
  }

  // ------------------------------------------------------------------ diagnostics

  /**
   * Ordered, non-throwing verification report (milestone tool). With a
   * password supplied the encrypted handshake and authenticated read probes
   * run too; the password is used in-memory only and never stored here.
   */
  async diagnostics(options?: { password?: string }): Promise<RouterDiagnosticsReport> {
    const startedAt = new Date().toISOString();
    const checks: DiagnosticCheck[] = [];
    const notes: string[] = [];
    let authenticated = false;

    const run = async (id: string, label: string, fn: () => Promise<{ status: DiagnosticCheck["status"]; detail?: string | null; extra?: Partial<DiagnosticCheck> }>): Promise<void> => {
      const t0 = Date.now();
      try {
        const outcome = await fn();
        checks.push({ id, label, durationMs: Date.now() - t0, httpStatus: null, requiresAuth: false, ...outcome.extra, ...outcome });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        checks.push({ id, label, status: "error", detail: message, durationMs: Date.now() - t0, httpStatus: null, requiresAuth: false });
      }
    };

    // 1. Fingerprint page + device info (pre-auth, harmless GETs/probes).
    let fingerprint: RouterFingerprint | null = null;
    await run("fingerprint", "Management UI fingerprint", async () => {
      const [pageInfo, deviceInfo] = await Promise.allSettled([this.fetchFingerprintPage(), this.probeDeviceInfo()]);
      if (pageInfo.status === "fulfilled" && pageInfo.value) fingerprint = pageInfo.value;
      if (deviceInfo.status === "fulfilled" && deviceInfo.value) {
        fingerprint = { ...fingerprint, ...deviceInfo.value };
      }
      if (!fingerprint || (!fingerprint.model && !fingerprint.firmwareVersion)) {
        return { status: "error", detail: "could not read firmware marker or device info (check reachability)" };
      }
      const parts = [fingerprint.model, fingerprint.firmwareVersion, fingerprint.uiType ? `ui-type=${fingerprint.uiType}` : null].filter(Boolean).join(", ");
      return { status: "verified", detail: `identified: ${parts || "unknown"}`, extra: { detail: `identified: ${parts || "unknown"}` } };
    });

    // 2. Pre-auth handshake prerequisites.
    await run("preauth_keys", "RSA key exchange endpoint (login?form=keys)", async () => {
      const res = await this.client.post("/login?form=keys", { operation: "read" });
      const record = asRecord(res.payload);
      if (res.httpStatus === 200 && record) return { status: "verified", detail: `mode=${String(record.mode ?? "?")}, exponent=${String((record.password as unknown[] | undefined)?.[1] ?? "?")} returned` };
      return { status: res.httpStatus === 200 ? "needs_testing" : "error", detail: `HTTP ${res.httpStatus}` };
    });

    await run("preauth_auth", "Session sequence endpoint (login?form=auth)", async () => {
      const res = await this.client.post(EP.auth, { operation: "read" });
      const inner = asRecord(res.payload) ? pickNestedRecord(res.payload, "data") : null;
      if (res.httpStatus === 200 && (inner?.seq || (asRecord(res.payload)?.seq))) return { status: "verified", detail: "seq + key material delivered" };
      return { status: "error", detail: `HTTP ${res.httpStatus} without seq/key` };
    });

    await run("preauth_device_info", "Device info endpoint (login?form=get_deviceInfo)", async () => {
      const res = await this.client.post(EP.deviceInfo, { operation: "read" });
      if (res.httpStatus === 200) return { status: "verified", detail: safeDeviceInfo(res.payload) };
      return { status: "error", detail: `HTTP ${res.httpStatus}` };
    });

    await run("vercode_state", "Vercode / one-time-code state (login?form=password)", async () => {
      const res = await this.client.post(EP.passwordState, { operation: "read" });
      const record = asRecord(res.payload);
      if (record && "enable_rec" in record) {
        const enabled = Boolean(record.enable_rec);
        return {
          status: "verified",
          detail: `enable_rec=${enabled}${enabled ? " — login may require a vercode; encrypted form=login flow will be attempted first" : ""}`,
        };
      }
      return { status: res.httpStatus === 200 ? "needs_testing" : "error", detail: safeDeviceInfo(res.payload) || `HTTP ${res.httpStatus}` };
    });

    // 3. Authenticated section (only with a supplied password). The override
    //    is in-memory for this run only and always removed afterwards.
    const password = options?.password;
    if (password) {
      this.options.passwordOverride = password;
      try {
        await run("login_handshake", "Encrypted login handshake (form=login, AES+RSA)", async () => {
          await this.login(password);
          authenticated = true;
          return { status: "verified", detail: "stok received; encrypted session established", extra: { requiresAuth: true } };
        });

        if (authenticated) {
          await this.runAuthenticatedChecks(checks);
        } else {
          notes.push("Authentication failed — all authenticated capabilities remain unverified. Check the password, or whether this unit forces vercode login.");
        }
      } finally {
        delete this.options.passwordOverride;
        // The diagnostics run owns its own session lifecycle: always tear it
        // down so later connect()/operations authenticate fresh and honestly.
        this.resetSession();
      }
    } else {
      notes.push("No password supplied: handshake and authenticated probes were skipped. Run diagnostics with a password to verify client retrieval and blacklist access on this hardware.");
    }

    // Write-path state is reported on every run, authenticated or not — the
    // operator must always see what blocking would require before enabling it.
    await this.pushWriteStateChecks(checks);

    const summary = summarize(checks);
    if (fingerprint) notes.unshift(`Firmware context: ${JSON.stringify(fingerprint)}`);
    notes.push("Blacklist writes are only possible after the read-side checks pass AND the router-write opt-in is enabled in connection settings; PortWatch never toggles access-control mode or enables it via API.");

    return { generatedAt: startedAt, providerId: this.id, baseUrl: this.options.baseUrl, authenticated, fingerprint, checks, summary, notes };
  }

  private async runAuthenticatedChecks(checks: DiagnosticCheck[]): Promise<void> {
    const push = (check: DiagnosticCheck): void => {
      checks.push({ requiresAuth: true, ...check });
    };

    // Client list endpoints — existence verified by probing; exact field names
    // are marked needs_testing until a real device confirms the mapping.
    for (const [id, endpoint] of [["clients_dhcp", AUTH_EP.dhcpClients], ["clients_imb", AUTH_EP.imbClients]] as const) {
      try {
        const res = await this.client.post(endpoint, { operation: "read" });
        const rows = extractClientRows(res.payload ?? res.envelope);
        if (rows) {
          push({ id, label: `Client list (${endpoint})`, status: "needs_testing", detail: `${rows.length} entr(ies) returned; field-level mapping needs confirmation against the device`, httpStatus: res.httpStatus });
        } else {
          push({ id, label: `Client list (${endpoint})`, status: res.httpStatus === 200 ? "needs_testing" : "error", detail: rows === null ? "response shape not recognised" : undefined, httpStatus: res.httpStatus });
        }
      } catch (error) {
        push({ id, label: `Client list (${endpoint})`, status: "error", detail: error instanceof Error ? error.message : String(error), httpStatus: null });
      }
    }

    // Access-control read side.
    for (const [id, endpoint, label] of [
      ["ac_mode", AUTH_EP.accessMode, "Access-control mode"],
      ["ac_black_list", AUTH_EP.blackList, "Blacklist entries"],
    ] as const) {
      try {
        const res = await this.client.post(endpoint, { operation: endpoint === AUTH_EP.blackList ? "load" : "read" });
        push({ id, label, status: res.httpStatus === 200 ? "needs_testing" : "error", detail: res.httpStatus === 200 ? "endpoint reachable; semantics unconfirmed (read-only probe)" : `HTTP ${res.httpStatus}`, httpStatus: res.httpStatus });
      } catch (error) {
        push({ id, label, status: "error", detail: error instanceof Error ? error.message : String(error), httpStatus: null });
      }
    }
  }

  /**
   * Honest reporting of the destructive write path. Never probed (a failed
   * probe is still a real write attempt against production access control),
   * so its status reflects configuration and verified preconditions only.
   */
  private async pushWriteStateChecks(checks: DiagnosticCheck[]): Promise<void> {
    const mode = this.isAuthenticated ? await this.currentAccessMode() : null;

    let status: DiagnosticCheck["status"];
    let detail: string;
    if (!this.isAuthenticated) {
      status = "needs_testing";
      detail = "requires a successful authenticated diagnostics run first — the write path is never probed blind";
    } else if (mode !== "black") {
      status = "unsupported";
      detail = `access-control mode is '${mode ?? "unknown"}'; blacklist writes require 'black' mode, which PortWatch will not switch automatically`;
    } else if (!this.options.enableAccessControl) {
      status = "unsupported";
      detail = "read side OK but the write opt-in is disabled — enable it in connection settings after verifying reads on this hardware";
    } else {
      status = "needs_testing";
      detail = "implemented against the verified firmware shapes; first write remains operator-confirmed (control-service) and is not auto-probed here";
    }

    checks.push({ id: "blacklist_write", label: "Blacklist insert/remove (write)", status, detail, durationMs: 0, httpStatus: null, requiresAuth: this.isAuthenticated });
    checks.push({
      id: "ac_mode_switch",
      label: "Enable access control / switch mode (write)",
      status: "unsupported",
      detail: "not implemented: exact write shapes for these forms were not observable in the firmware bundle; use the router UI. Switching modes unattended can lock out legitimate users.",
      durationMs: 0,
      httpStatus: null,
    });
  }

  // ------------------------------------------------------------------ fingerprint helpers

  private async fetchFingerprintPage(): Promise<RouterFingerprint | null> {
    try {
      const response = await fetch(`${this.options.baseUrl.replace(/\/$/, "")}${EP.fingerprintPage}`, { signal: AbortSignal.timeout(5_000) });
      if (!response.ok) return null;
      const html = await response.text();
      const version = /version=([^"&\s]+)/.exec(html)?.[1] ?? null;
      const uiType = /ui-type=([^"&\s]+)/.exec(html)?.[1] ?? null;
      const hardware = /hardware[_-]?rev[^a-zA-Z0-9.]+([A-Za-z0-9._-]+)/i.exec(html)?.[1] ?? null;
      if (!version && !uiType) return null;
      return { firmwareVersion: version, uiType, hardwareVersion: hardware };
    } catch {
      return null;
    }
  }

  private async probeDeviceInfo(): Promise<RouterFingerprint | null> {
    try {
      const res = await this.client.post(EP.deviceInfo, { operation: "read" });
      const record = pickNestedRecord(res.payload, "data") ?? asRecord(res.payload);
      if (!record) return null;
      const model = pickString(record.model, record.productName);
      const firmware = pickString(record.firmwareVersion, record.softwareVersion, record.version);
      const hardware = pickString(record.hardwareVersion, record.hwVersion);
      if (!model && !firmware && !hardware) return null;
      return { model, firmwareVersion: firmware, hardwareVersion: hardware };
    } catch {
      return null;
    }
  }
}

// ---------------------------------------------------------------------------
// Response-shape helpers (defensive: field names below were not all observable)
// ---------------------------------------------------------------------------

function pickNestedRecord(value: unknown, key: string): Record<string, unknown> | null {
  const record = asRecord(value);
  return record && asRecord(record[key]) ? asRecord(record[key]) : null;
}

function readErrorCode(body: Record<string, unknown> | null): string {
  if (!body) return "";
  for (const key of ["errorCode", "errorcode", "error", "error_code"]) {
    const value = body[key];
    if (value !== undefined && value !== null && value !== "") return String(value);
  }
  return "";
}

function safeDeviceInfo(payload: unknown): string {
  const record = asRecord(payload) ? pickNestedRecord(payload, "data") ?? asRecord(payload) : null;
  if (!record) return "";
  const bits = ["model", "firmwareVersion", "hardwareVersion"].map((key) => (record[key] ? `${key}=${String(record[key])}` : null)).filter(Boolean);
  return bits.join(", ");
}

function normalizeMac(mac: string | null | undefined): string | null {
  if (!mac) return null;
  const cleaned = mac.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
  return cleaned.length === 12 ? `${cleaned.slice(0, 2)}:${cleaned.slice(2, 4)}:${cleaned.slice(4, 6)}:${cleaned.slice(6, 8)}:${cleaned.slice(8, 10)}:${cleaned.slice(10, 12)}` : null;
}

function toBooleanOrNull(value: unknown): boolean | null {
  if (typeof value === "boolean") return value;
  if (value === 1 || value === "1" || value === "online" || value === true) return true;
  if (value === 0 || value === "0" || value === "offline" || value === false) return false;
  return null;
}

function connectionLabel(raw: string | null): string | null {
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (lower.includes("wire") || lower.includes("wlan") || lower.includes("wifi")) return "wireless";
  if (lower.includes("eth") || lower.includes("cable") || lower === "1" || lower === "0") return "wired";
  return raw;
}

/** Extracts a list of client-ish rows from any plausible envelope shape. */
function extractClientRows(payload: unknown): Array<Record<string, unknown>> | null {
  const queue: unknown[] = [payload];
  for (let depth = 0; depth < 4 && queue.length > 0; depth += 1) {
    const next: unknown[] = [];
    for (const item of queue) {
      if (Array.isArray(item)) {
        const rows = item.filter((row): row is Record<string, unknown> => asRecord(row) !== null);
        if (rows.length > 0) return rows;
      } else {
        const record = asRecord(item);
        if (record) next.push(...Object.values(record));
      }
    }
    queue.length = 0;
    queue.push(...next);
  }
  return null;
}

/** True when a blacklist entry matches the control target (mac or ip). */
function targetMatches(entry: Record<string, unknown>, target: ControlTarget): boolean {
  const entryMac = normalizeMac(pickString(entry.mac, entry.macAddress));
  const targetMac = normalizeMac(target.mac);
  if (targetMac && entryMac && entryMac === targetMac) return true;
  const entryIp = pickString(entry.ipaddr, entry.ip);
  return Boolean(target.ip && entryIp && entryIp === target.ip);
}

function summarize(checks: DiagnosticCheck[]): RouterDiagnosticsReport["summary"] {
  return {
    verified: checks.filter((c) => c.status === "verified").length,
    needsTesting: checks.filter((c) => c.status === "needs_testing").length,
    unsupported: checks.filter((c) => c.status === "unsupported").length,
    errors: checks.filter((c) => c.status === "error").length,
  };
}


