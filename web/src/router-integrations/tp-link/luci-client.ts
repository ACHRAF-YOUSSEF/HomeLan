import type { TpLinkEncryptor } from "./encryptor";

/**
 * Transport layer for the TP-Link LUCI-ish management interface, ported from
 * the firmware's axios setup (`_t` instance + interceptors `Ro`/`Zl`/`zl` in
 * `update-store-B5mxx_Bs.js`, verified against a live Archer AX12,
 * firmware `AX12v1_1.10.2`). Rules reproduced:
 *
 * 1. Every request is POST to `/cgi-bin/luci/;stok=<token><path>`. Before
 *    login the token segment is empty (`;stok=`).
 * 2. Bodies are form-urlencoded; object values are JSON.stringify-ed,
 *    primitives stay raw (firmware `Us`/`Fo`).
 * 3. URLs in the pre-auth whitelist are sent as plaintext; every other path
 *    is encrypted with the session encryptor (`rc`/needEncrypt logic). Login
 *    responses come back wrapped: envelope `{data: "<aes-base64>"}` which is
 *    decrypted and re-parsed (`Yl`).
 * 4. Error codes are normalised from `errorCode | error | errorcode |
 *    error_code` (firmware `Ql`). `"timeout"` signals an expired/reset session.
 * 5. Authenticated requests carry the `sysauth` session cookie captured from
 *    the login response (`set-cookie`); the router validates reads by cookie +
 *    stok together (verified live on the Archer AX12).
 */

/** Firmware URL whitelist `tc`: these paths skip encryption even post-login. */
export const PRE_AUTH_WHITELIST: ReadonlySet<string> = new Set([
  "/domain_login?form=dlogin",
  "/locale?form=lang",
  "/locale?form=list",
  "/locale?form=multilang",
  "/locale?form=country",
  "/login?form=check_factory_default",
  "/login?form=cloud_bind_status",
  "/login?form=auth",
  "/login?form=keys",
  "/login?form=password",
  "/login?form=vercode",
  "/login?form=get_deviceInfo",
  "/login?form=get_token",
  "/login?form=check_internet",
  "/login?form=get_eweb_url",
  "/login?form=get_firmware_info",
  "/login?form=sysmode",
  "/login?form=get_logo_url",
  "/wan_error?form=read",
  "/wan_error?form=never",
  "/upgrade?form=set",
  "/upgrade?form=info",
  "/domain_redirect?form=get",
  "/admin/firmware?form=config_multipart",
  "/admin/firmware?form=save_upgrade",
  "/admin/openvpn?form=export",
  "/admin/syslog?form=save_log",
  "/admin/qos?form=update_database",
  "/blocking?form=vercode",
  "/debug?form=cmd",
  "/debug?form=upload",
  "/debug?form=refresh",
  "/accessibility?form=accessibility_state",
  "/device_config?form=config",
]);

/** Minimal crypto surface the client needs (satisfied by TpLinkEncryptor). */
export interface LuciCrypto {
  encrypt(payload: string, withAesKey?: boolean): { sign: string; data: string } | Record<string, never>;
  decrypt(base64: string): string;
}

export class TransportError extends Error {
  constructor(
    public readonly kind: "unreachable" | "bad_response",
    message: string,
  ) {
    super(message);
    this.name = "TransportError";
  }
}

export interface LuciResponse {
  httpStatus: number;
  /** Parsed outer envelope (may be null for non-JSON bodies). */
  envelope: Record<string, unknown> | null;
  /** Best-effort effective payload: decrypted+parsed inner when encryption applied. */
  payload: unknown;
  rawText: string;
  /** errorCode === "timeout" — session was reset/expired (firmware `jl`). */
  sessionExpired: boolean;
  /** Raw Set-Cookie headers of the response (login issues `sysauth=<token>`). */
  setCookies: string[];
}

/** Form-encode a field map exactly like firmware `Fo`/`Us`. */
export function serializeFields(fields: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined || value === null) continue;
    const serialized = typeof value !== "object" ? String(value) : JSON.stringify(value);
    parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(serialized)}`);
  }
  return parts.join("&");
}

/** Normalise every error-key spelling to `errorCode` (firmware `Ql`). */
function normaliseErrorCode(body: Record<string, unknown>): string {
  for (const key of ["errorCode", "error", "errorcode", "error_code"]) {
    const value = body[key];
    if (value !== undefined && value !== null && value !== "") return String(value);
  }
  return "";
}

/**
 * Raw Set-Cookie values of a response. `getSetCookie()` (undici/Node ≥18.14)
 * is preferred because it never folds multiple cookies into one comma-joined
 * string; the single-header fallback keeps older runtimes working.
 */
function extractSetCookies(response: Response): string[] {
  const headers = response.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const single = headers.get("set-cookie");
  return single ? [single] : [];
}

export class LuciClient {
  private token = "";
  private cookie = "";

  constructor(
    private readonly baseUrl: string,
    private readonly crypto: LuciCrypto,
    private readonly timeoutMs = 10_000,
  ) {}

  setToken(token: string): void {
    this.token = token;
  }

  get hasToken(): boolean {
    return this.token !== "";
  }

  /**
   * Session cookie captured from the login response (`sysauth=<value>`). The
   * router authenticates encrypted reads by this cookie, not by the URL stok
   * alone — verified live: stok + correct HMAC but no cookie is answered with
   * an unprocessed `{"data":""}` envelope.
   */
  setCookie(value: string): void {
    this.cookie = value;
  }

  get hasCookie(): boolean {
    return this.cookie !== "";
  }

  /**
   * Core POST. `encryptPath` defaults to "not whitelisted" (firmware `rc`).
   * Never throws on business-level failure — returns the envelope so the
   * caller decides; only transport faults raise {@link TransportError}.
   */
  async post(path: string, fields: Record<string, unknown>, options?: { encrypt?: boolean; withAesKey?: boolean }): Promise<LuciResponse> {
    const url = `${this.baseUrl.replace(/\/$/, "")}/cgi-bin/luci/;stok=${this.token}${path}`;
    const encrypted = options?.encrypt ?? !PRE_AUTH_WHITELIST.has(path);

    let body = fields;
    if (encrypted) {
      const envelope = this.crypto.encrypt(serializeFields(fields), options?.withAesKey ?? false);
      if (!("data" in envelope)) {
        throw new TransportError("bad_response", "encryptor not initialised for encrypted request");
      }
      body = { sign: envelope.sign, data: envelope.data };
    }

    let response: Response;
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Cache-Control": "no-cache",
      };
      if (this.cookie) headers.Cookie = this.cookie;
      response = await fetch(url, {
        method: "POST",
        headers,
        body: serializeFields(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw new TransportError("unreachable", `could not reach router at ${this.baseUrl}: ${(error as Error).message}`);
    }

    const rawText = await response.text();
    const setCookies = extractSetCookies(response);
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return { httpStatus: response.status, envelope: null, payload: null, rawText, sessionExpired: false, setCookies };
    }

    if (parsed === null || typeof parsed !== "object") {
      return { httpStatus: response.status, envelope: null, payload: parsed, rawText, sessionExpired: false, setCookies };
    }

    const envelope = parsed as Record<string, unknown>;
    let payload: unknown = envelope;
    let sessionExpired = normaliseErrorCode(envelope) === "timeout";

    // Encrypted responses wrap the real payload inside a ciphertext string.
    // (Applies to the login POST itself: the encryptor key exists before any token.)
    if (encrypted && typeof envelope.data === "string") {
      try {
        const inner = JSON.parse(this.crypto.decrypt(envelope.data));
        if (inner && typeof inner === "object") {
          payload = inner;
          sessionExpired = normaliseErrorCode(inner) === "timeout";
        }
      } catch {
        // Keep the raw envelope; caller surfaces a bad-response diagnostic.
      }
    }

    return { httpStatus: response.status, envelope, payload, rawText, sessionExpired, setCookies };
  }
}
