import { randomUUID } from "node:crypto";
import type { DiagnosticCheck, RouterCapabilities, RouterClientInfo, RouterDiagnosticsReport, RouterFingerprint, TrafficSample } from "../shared/types";
import type { AccessStateSnapshot, ControlTarget, RouterProvider } from "./types";
import { RouterError } from "./types";
import { TpLinkEncryptor, deriveSecurityProfile } from "./tp-link/encryptor";
import { LuciClient, TransportError } from "./tp-link/luci-client";
import { rsaEncryptPassword, sha256Hex } from "./tp-link/crypto";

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
  keys: "/login?form=keys",
  deviceInfo: "/login?form=get_deviceInfo",
  deviceConfig: "/device_config?form=config",
  checkInternet: "/login?form=check_internet",
  passwordState: "/login?form=password",
  login: "/login?form=login",
  logout: "/admin/system?form=logout",
  fingerprintPage: "/webpages/index.html",
} as const;

/**
 * Authenticated endpoints and the operations the firmware bundle assigns to
 * them (`dhcp-tOTPQ8rg.js`: dhcps client list is `load`, dhcps setting is
 * `read`; `index-*.js`: imb client_list is `read`). The client-list shapes are
 * verified live; the access-control shapes come from the bundle only.
 */
const AUTH_EP = {
  dhcpClients: "/admin/dhcps?form=client",
  dhcpSetting: "/admin/dhcps?form=setting",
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
  /** Test seam: encryptor instance (tests inject a capturing signer). */
  encryptor?: TpLinkEncryptor;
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
  private readonly encryptor: TpLinkEncryptor;
  private options: TpLinkArcherOptions;
  private token = "";
  private session: AuthSession | null = null;
  private cachedCapabilities: RouterCapabilities | null = null;
  private fingerprintCache: RouterFingerprint | null = null;
  /**
   * Certification list from `/device_config?form=config` (pre-auth whitelist),
   * or null when it could not be read. Drives the encryptor's security profile
   * exactly like the firmware's `Br.isSupport`.
   */
  private certification: string[] | null = null;

  constructor(options: TpLinkArcherOptions) {
    this.options = options;
    this.encryptor = options.encryptor ?? new TpLinkEncryptor();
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

    // `form=keys` serves the RSA key that encrypts the password field itself
    // (firmware login builds `password = de(pw, encryptKey)` where
    // `encryptKey = keys.password`, i.e. the `[n, e]` pair from this endpoint —
    // distinct from the `form=auth` transport key used for the signature).
    let passwordKey: { nHex: string; eHex: string };
    try {
      const res = await this.client.post(EP.keys, { operation: "read" });
      const outer = asRecord(res.payload);
      const inner = asRecord(outer?.data) ?? outer;
      const arr = inner && Array.isArray(inner.password) ? (inner.password as unknown[]) : null;
      if (!arr || arr.length < 2 || typeof arr[0] !== "string" || typeof arr[1] !== "string") {
        throw new RouterError("bad_response", "unexpected /login?form=keys response (no password key)");
      }
      passwordKey = { nHex: String(arr[0]), eHex: String(arr[1]) };
    } catch (error) {
      throw this.mapTransport(error, "password key (login?form=keys) failed");
    }

    // Firmware Fn(): local login hash seed is SHA256("admin" + password).
    const hash = sha256Hex(`admin${pw}`);

    // The firmware's FEATURE_MAP resolves against the device certification
    // list (`Br.isSupport`), served by this pre-auth whitelist endpoint: OAEP
    // vs v1.5 transport signatures, GDPR HMAC read signatures and per-request
    // hash replacement are all certification-gated. Unavailable certification
    // keeps the firmware's empty-certification behaviour (v1.5 transport + RSA
    // reads + stable hash); a certification-gated device then rejects the
    // login with HTTP 403, which the error below reports honestly.
    this.certification = null;
    try {
      const res = await this.client.post(EP.deviceConfig, { operation: "read" });
      const record = pickNestedRecord(res.payload, "data") ?? asRecord(res.payload);
      const cert = record?.certification;
      if (Array.isArray(cert)) {
        this.certification = cert.filter((entry): entry is string => typeof entry === "string");
        this.encryptor.configureSecurity(deriveSecurityProfile(this.certification));
      }
    } catch {
      // certification unavailable — the default profile applies to this attempt
    }

    this.encryptor.init(hash, handshake.seq, handshake.nHex, handshake.eHex);

    // The password field is RSA PKCS#1 v1.5-encrypted with the keys-endpoint
    // key before the whole body is AES-encrypted (firmware `de()` → static
    // `cr.encrypt()`); sending plaintext is rejected by the router (HTTP 403).
    const passwordField = rsaEncryptPassword(pw, passwordKey.nHex, passwordKey.eHex);

    let stok: string | null;
    let sysauth = "";
    try {
      // Firmware LocalLogin's first attempt sends {password, operation:"login"}
      // with NO `confirm` field (`qn()` receives `undefined` and `Fo()` drops
      // it); `confirm:true` only appears on the retry after a user-conflict
      // prompt. Reproduce the exact field set — the router validates the whole
      // encrypted body.
      const res = await this.client.post(EP.login, { password: passwordField, operation: "login" }, { withAesKey: true });
      if (res.httpStatus === 403) {
        const hint =
          this.certification === null
            ? " — device certification could not be read, so the security profile (OAEP/HMAC signing) could not be derived"
            : "";
        throw new RouterError("unauthorized", `router rejected the login request (HTTP 403)${hint}`);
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
      // The router authenticates encrypted reads by the `sysauth` session
      // cookie set by this response, not by the URL stok alone — verified
      // live: stok + valid HMAC signature but no cookie is answered with an
      // unprocessed `{"data":""}` envelope.
      sysauth = extractSysAuth(res.setCookies);
      if (!sysauth) {
        throw new RouterError(
          "bad_response",
          "login succeeded but the router issued no sysauth session cookie — authenticated reads cannot work without it (check for a proxy in front of the router)",
        );
      }
    } catch (error) {
      throw this.mapTransport(error, "encrypted login (form=login) failed");
    }

    this.token = stok;
    this.session = handshake;
    this.encryptor.setAuthenticated(true);
    this.client.setToken(stok);
    this.client.setCookie(sysauth);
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
    this.client.setCookie("");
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
    // Operations follow the firmware bundle: dhcps client list = `load`,
    // imb client_list = `read`.
    for (const [endpoint, operation] of [
      [AUTH_EP.dhcpClients, "load"],
      [AUTH_EP.imbClients, "read"],
    ] as const) {
      try {
        const res = await this.authPost(endpoint, { operation });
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
    // Firmware dhcp chunk: the client list is fetched with operation `load`
    // (`t.load(i)` in dhcp-tOTPQ8rg.js) — verified live, returning rows
    // `{leasetime, name, macaddr, ipaddr}` (dash-separated uppercase MACs).
    const raw = await this.authPost(AUTH_EP.dhcpClients, { operation: "load" });
    const rows = extractClientRows(raw);
    if (!rows) {
      throw new RouterError("bad_response", `client list endpoint (${AUTH_EP.dhcpClients}) returned an unexpected shape — run diagnostics to inspect`);
    }

    const byKey = new Map<string, RouterClientInfo>();
    for (const row of rows) {
      const info: RouterClientInfo = {
        ip: pickString(row.ipaddr, row.ip, row.hostIp, row.lanIp),
        mac: normalizeMac(pickString(row.macaddr, row.mac, row.macAddress, row.hwAddr)),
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
      const page = pageInfo.status === "fulfilled" ? pageInfo.value : null;
      const info = deviceInfo.status === "fulfilled" ? deviceInfo.value : null;
      if (page || info) {
        // Per-field coalesce — a naive object spread would let one probe's
        // null fields (e.g. get_deviceInfo without firmwareVersion) clobber
        // values the other probe actually found.
        fingerprint = {
          model: info?.model ?? page?.model ?? null,
          firmwareVersion: page?.firmwareVersion ?? info?.firmwareVersion ?? null,
          hardwareVersion: page?.hardwareVersion ?? info?.hardwareVersion ?? null,
          uiType: page?.uiType ?? null,
        };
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
      // The router nests the payload under `data` (verified live).
      const record = pickNestedRecord(res.payload, "data") ?? asRecord(res.payload);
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
      // The router nests the payload under `data` (verified live).
      const record = pickNestedRecord(res.payload, "data") ?? asRecord(res.payload);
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

    // Client list endpoints. Operations follow the firmware bundle: the dhcps
    // client list uses `load` (dhcp chunk `t.load(i)`), imb client_list uses
    // `read` (`$.read(Je)`). The dhcps row fields (ipaddr/macaddr/name/
    // leasetime) are mapped from the bundle AND were confirmed live, so a
    // successful parse with those fields reports `verified`; imb stays
    // needs_testing (bundle-only knowledge).
    for (const [id, endpoint, operation, fieldVerified] of [
      ["clients_dhcp", AUTH_EP.dhcpClients, "load", true],
      ["clients_imb", AUTH_EP.imbClients, "read", false],
    ] as const) {
      try {
        const res = await this.client.post(endpoint, { operation });
        const rows = extractClientRows(res.payload ?? res.envelope);
        if (rows) {
          const first = rows[0] as Record<string, unknown>;
          const mapped =
            pickString(first.ipaddr, first.ip) !== null && normalizeMac(pickString(first.macaddr, first.mac, first.macAddress)) !== null;
          push({
            id,
            label: `Client list (${endpoint})`,
            status: fieldVerified && res.httpStatus === 200 && mapped ? "verified" : "needs_testing",
            detail: fieldVerified
              ? `${rows.length} entr(ies) returned; ipaddr/macaddr/name mapping confirmed against this device`
              : `${rows.length} entr(ies) returned; field-level mapping needs confirmation against the device`,
            httpStatus: res.httpStatus,
          });
        } else {
          push({ id, label: `Client list (${endpoint})`, status: res.httpStatus === 200 ? "needs_testing" : "error", detail: rows === null ? "response shape not recognised" : undefined, httpStatus: res.httpStatus });
        }
      } catch (error) {
        push({ id, label: `Client list (${endpoint})`, status: "error", detail: error instanceof Error ? error.message : String(error), httpStatus: null });
      }
    }

    // DHCP server settings — reachability probe with the `read` operation
    // (verified live); field semantics stay needs_testing.
    try {
      const res = await this.client.post(AUTH_EP.dhcpSetting, { operation: "read" });
      push({ id: "dhcp_setting", label: `DHCP settings (${AUTH_EP.dhcpSetting})`, status: res.httpStatus === 200 ? "needs_testing" : "error", detail: res.httpStatus === 200 ? "endpoint reachable (read-only probe); field semantics unconfirmed" : `HTTP ${res.httpStatus}`, httpStatus: res.httpStatus });
    } catch (error) {
      push({ id: "dhcp_setting", label: `DHCP settings (${AUTH_EP.dhcpSetting})`, status: "error", detail: error instanceof Error ? error.message : String(error), httpStatus: null });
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
      // Two marker shapes observed across probe runs: the current firmware
      // serves separate `<meta name="version" content="...">` tags, while the
      // `version=...&ui-type=...` query-string form (inside a content
      // attribute) appears on other builds — try both.
      const version = /<meta name="version" content="([^"]+)"/.exec(html)?.[1] ?? /version=([^"&\s]+)/.exec(html)?.[1] ?? null;
      const uiType = /<meta name="ui-type" content="([^"]+)"/.exec(html)?.[1] ?? /ui-type=([^"&\s]+)/.exec(html)?.[1] ?? null;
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

/**
 * Extracts the `sysauth=<value>` cookie pair from raw Set-Cookie headers of
 * the login response. The full name=value pair is what must go back in the
 * `Cookie` header (verified live: `Cookie: sysauth=<value>`).
 */
function extractSysAuth(setCookies: string[]): string {
  for (const cookie of setCookies) {
    const match = /^sysauth=[^;\s]+/.exec(cookie.trim());
    if (match) return match[0];
  }
  return "";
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


