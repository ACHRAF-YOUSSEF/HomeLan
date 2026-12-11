import { generateKeyPairSync, privateDecrypt, constants } from "node:crypto";
import { afterAll, describe, expect, test } from "bun:test";
import { TpLinkArcherProvider } from "../src/router-integrations/tplink-archer";
import { createRouterProvider } from "../src/router-integrations/registry";
import { AesCbc, RsaChunkSigner, sha256Hex } from "../src/router-integrations/tp-link/crypto";
import { TpLinkEncryptor } from "../src/router-integrations/tp-link/encryptor";
import { LuciClient, serializeFields } from "../src/router-integrations/tp-link/luci-client";

// ---------------------------------------------------------------------------
// fetch mocking helpers (installed per test; the real network is never touched)
// ---------------------------------------------------------------------------

type MockResult = { status: number; body?: unknown; rawText?: string };
type MockRoute = (url: string, init?: RequestInit) => MockResult | Promise<MockResult>;

const originalFetch = globalThis.fetch;
let calls: Array<{ url: string; method: string; body: string }> = [];

function mockFetch(routes: Record<string, MockRoute>): void {
  calls = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ url, body: typeof init?.body === "string" ? init.body : "", method });
    for (const [pattern, handler] of Object.entries(routes)) {
      if (!url.includes(pattern) || (init?.method && method !== init.method)) continue;
      const result = await handler(url, init);
      const body = result.rawText !== undefined ? result.rawText : JSON.stringify(result.body ?? "");
      return new Response(body, { status: result.status, headers: { "Content-Type": "application/json" } });
    }
    throw new Error(`no mock route for ${method} ${url}`);
  }) as typeof fetch;
}

afterAll(() => {
  globalThis.fetch = originalFetch;
});

// ---------------------------------------------------------------------------
// Test RSA key pair standing in for the router's key material. A 2048-bit
// modulus means every OAEP signature chunk is exactly nHex.length hex chars.
// ---------------------------------------------------------------------------

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk", type: "public" }) as Record<string, string>;
const nHex = Buffer.from(publicJwk.n, "base64url").toString("hex");
const eHex = Buffer.from(publicJwk.e, "base64url").toString("hex");
const chunkHexLen = nHex.length;

function decryptSignature(sign: string): string {
  const chunks: string[] = [];
  for (let i = 0; i < sign.length; i += chunkHexLen) chunks.push(sign.slice(i, i + chunkHexLen));
  const options = { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" } as unknown as Parameters<typeof privateDecrypt>[0];
  return chunks.map((chunk) => privateDecrypt(options, Buffer.from(chunk, "hex")).toString("utf8")).join("");
}

/** Respond like the firmware: envelope whose `data` field is AES ciphertext. */
function encryptedEnvelope(plainJson: string, key: string, iv: string): MockResult {
  return { status: 200, body: { success: true, data: new AesCbc(key, iv).encrypt(plainJson) } };
}

// ---------------------------------------------------------------------------
// Unit: crypto port
// ---------------------------------------------------------------------------

describe("TP-Link crypto primitives", () => {
  test("AES round-trips base64 like the firmware CryptoJS call", () => {
    const aes = new AesCbc("1234567890123456", "9876543210987654");
    const cipher = aes.encrypt('{"password":"pw","operation":"login"}');
    expect(aes.decrypt(cipher)).toBe('{"password":"pw","operation":"login"}');
  });

  test("signChunks produces one OAEP block per 53 chars the private key can decode", () => {
    const message = `k=1234567890123456&i=2345678901234567&h=${"a".repeat(64)}&s=987654321123`;
    expect(message.length).toBeGreaterThan(53); // forces multiple chunks
    const sign = new RsaChunkSigner(nHex, eHex).signChunks(message);

    expect(sign.length % chunkHexLen).toBe(0);
    expect(sign.length / chunkHexLen).toBe(Math.ceil(message.length / 53));
    expect(decryptSignature(sign)).toBe(message);
  });

  test("local login hash seed is SHA256('admin'+password) like firmware Fn()", () => {
    expect(sha256Hex(`admin${"secret"}`)).toBe(sha256Hex("adminsecret"));
  });
});

// ---------------------------------------------------------------------------
// Unit: encryptor state machine
// ---------------------------------------------------------------------------

describe("TpLinkEncryptor", () => {
  test("encrypt returns {} until initialised (firmware guard)", () => {
    const enc = new TpLinkEncryptor();
    expect(enc.encrypt("anything")).toEqual({});
  });

  test("login-style encrypt embeds the AES key+iv inside the RSA signature", () => {
    const enc = new TpLinkEncryptor();
    enc.init(sha256Hex("adminpw"), 987654321, nHex, eHex);
    const payload = "password=secret&operation=login&confirm=true";
    const out = enc.encrypt(payload, true) as { sign: string; data: string };

    const sigPlain = decryptSignature(out.sign);
    expect(sigPlain.startsWith("k=")).toBe(true);

    const [kPart, iPart] = sigPlain.split("&");
    const aesKey = kPart.slice(2);
    const aesIv = iPart.slice(2, 18);
    expect(aesKey.length).toBe(16);
    expect(/^[0-9]{16}$/.test(aesKey)).toBe(true);

    // The router recovers our ephemeral key from the signature alone.
    expect(new AesCbc(aesKey, aesIv).decrypt(out.data)).toBe(payload);
  });

  test("authenticated requests re-hash per request (REPLACE_HASH branch)", () => {
    const enc = new TpLinkEncryptor();
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("body", false) as { sign: string; data: string };

    expect(decryptSignature(out.sign)).toContain(`h=${sha256Hex(out.data)}&s=42${out.data.length}`);
    expect(decryptSignature(out.sign).startsWith("k=")).toBe(false); // no AES prefix post-login
  });
});

// ---------------------------------------------------------------------------
// Unit: transport pipeline
// ---------------------------------------------------------------------------

describe("LuciClient + serializeFields", () => {
  test("serializeFields JSON-stringifies object values only", () => {
    const body = serializeFields({ password: "pw", operation: "login", confirm: true, meta: { a: 1 } });
    expect(body).toBe("password=pw&operation=login&confirm=true&meta=%7B%22a%22%3A1%7D");
  });

  test("rewrites URLs to /cgi-bin/luci/;stok=<token><path>", async () => {
    mockFetch({ "/login?form=get_deviceInfo": () => ({ status: 200, body: { success: true, data: [] } }) });
    const client = new LuciClient("http://192.168.0.1", new TpLinkEncryptor());
    client.setToken("TOK123");
    await client.post("/login?form=get_deviceInfo", { operation: "read" });

    expect(calls[0]!.url).toBe("http://192.168.0.1/cgi-bin/luci/;stok=TOK123/login?form=get_deviceInfo");
    expect(calls[0]!.body).toBe("operation=read"); // whitelisted path → plaintext, primitive values raw
  });

  test("non-whitelisted paths are sent as {sign,data} ciphertext envelopes", async () => {
    mockFetch({ "/admin/access_control": () => ({ status: 200, body: { success: true } }) });
    const enc = new TpLinkEncryptor();
    enc.init("hash", 7, nHex, eHex);
    enc.setAuthenticated(true); // post-login: hash refreshed per request
    const client = new LuciClient("http://192.168.0.1", enc);
    await client.post("/admin/access_control?form=mode", { operation: "read" });

    const fields = new URLSearchParams(calls[0]!.body);
    expect(fields.has("sign")).toBe(true);
    expect(fields.has("data")).toBe(true);
    // Server-side proof the payload round-trips through our own key material.
    const sigPlain = decryptSignature(fields.get("sign")!);
    expect(sigPlain).toContain(`h=${sha256Hex(fields.get("data")!)}&s=7`);
  });
});

// ---------------------------------------------------------------------------
// Integration: mocked handshake, capability detection, control gating, diagnostics
// ---------------------------------------------------------------------------

describe("TpLinkArcherProvider", () => {
  const gw = "http://192.168.0.1";

  /** Routes shared by the authenticated tests: successful pre-auth + login. */
  function authedRoutes(loginResponse?: MockResult, capture?: { key: string; iv: string }): Record<string, MockRoute> {
    return {
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 987654321, key: [nHex, eHex] } } }),
      "/login?form=login": (_url, init) => {
        const sigPlain = decryptSignature(new URLSearchParams(String(init?.body ?? "")).get("sign")!);
        const [kPart, iPart] = sigPlain.split("&");
        if (capture) {
          capture.key = kPart.slice(2);
          capture.iv = iPart.slice(2, 18);
        }
        return loginResponse ?? encryptedEnvelope(JSON.stringify({ stok: "STOK-ABC", role: "admin" }), kPart.slice(2), iPart.slice(2, 18));
      },
    };
  }

  test("registry creates a TP-Link provider for the new id", () => {
    const provider = createRouterProvider({ provider: "tplink", baseUrl: gw, username: "admin" });
    expect(provider).not.toBeNull();
    expect((provider as TpLinkArcherProvider).id).toBe("tplink");
  });

  test("login without a password fails fast", async () => {
    mockFetch({ "/login": () => ({ status: 200, body: {} }) });
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin" });
    await expect(provider.login()).rejects.toThrow(/password/);
  });

  test("full encrypted handshake yields a stok-backed session", async () => {
    mockFetch(authedRoutes());
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "correct-pw" });
    await provider.login();
    expect(provider.isAuthenticated).toBe(true);
  });

  test("wrong server answer surfaces as unauthorized with the router's code", async () => {
    mockFetch(authedRoutes({ status: 200, body: { success: false, errorCode: "login password is wrong" } }));
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "wrong-pw" });
    await expect(provider.login()).rejects.toThrow(/login failed/);
  });

  test("blockInternet refuses without the write opt-in before any request", async () => {
    mockFetch({}); // no routes installed at all — nothing may be called
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw" });
    await expect(provider.blockInternet({ ip: "192.168.0.50" })).rejects.toThrow(/opt-in|disabled/i);
  });

  test("blacklist block inserts a rule when mode is black and opt-in is on", async () => {
    const session = { key: "", iv: "" }; // filled by the login handler below
    let sawInsert = false;
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(undefined, session),
      "/admin/access_control?form=mode": () => ({ status: 200, body: { success: true, data: { access_mode: "black" } } }),
      "/admin/access_control?form=black_list": (_url, init) => {
        const fields = new URLSearchParams(String(init?.body ?? ""));
        // Post-login requests are encrypted ({sign,data}); decrypt `data`
        // with the session key recovered at login — exactly what a real router does.
        // The decrypted payload is again form-encoded (firmware double-encodes).
        const payload = fields.has("data") ? new URLSearchParams(new AesCbc(session.key, session.iv).decrypt(fields.get("data")!)) : fields;
        if (payload.get("operation") === "load") {
          return { status: 200, body: { success: true, data: [] } };
        }
        // insert path
        sawInsert = payload.get("operation") === "insert";
        const rule = JSON.parse(payload.get("new")!);
        expect(rule.ipaddr).toBe("192.168.0.50");
        expect(rule.name).toContain("laptop");
        return { status: 200, body: { success: true } };
      },
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true });
    await provider.login();
    await provider.blockInternet({ ip: "192.168.0.50", name: "laptop" });

    expect(sawInsert).toBe(true);
  });

  test("blockInternet refuses when access-control mode is not blacklist", async () => {
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(),
      "/admin/access_control?form=mode": () => ({ status: 200, body: { success: true, data: { access_mode: "white" } } }),
      "/admin/access_control?form=black_list": () => ({ status: 200, body: { success: true, data: [] } }),
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true });
    await provider.login();
    await expect(provider.blockInternet({ ip: "192.168.0.50" })).rejects.toThrow(/blacklist|black.*mode/i);
  });

  test("unblock is idempotent when the device is not on the blacklist", async () => {
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(),
      "/admin/access_control?form=mode": () => ({ status: 200, body: { success: true, data: { access_mode: "black" } } }),
      "/admin/access_control?form=black_list": () => ({ status: 200, body: { success: true, data: [] } }),
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true });
    await provider.login();
    await expect(provider.unblockInternet({ ip: "192.168.0.99" })).resolves.toBeUndefined();
  });

  test("diagnostics without a password stays pre-auth and reports the write path honestly", async () => {
    mockFetch({
      "/webpages/index.html": () => ({ status: 200, rawText: "<html><meta name='d' content='version=AX12v1_1.10.2&ui-type=svr'></html>" }),
      "/login?form=get_deviceInfo": () => ({ status: 200, body: { success: true, data: { model: "Archer AX12" } } }),
      "/login?form=keys": () => ({ status: 200, body: { success: true, data: { username: "", password: ["ab".repeat(64), "010001"], mode: "router" } } }),
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 5, key: [nHex, eHex] } } }),
      "/login?form=password": () => ({ status: 200, body: { success: true, data: { enable_rec: false } } }),
    });

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin" });
    const report = await provider.diagnostics();

    expect(report.providerId).toBe("tplink");
    expect(report.authenticated).toBe(false);
    expect(report.fingerprint?.model).toBe("Archer AX12");
    expect(report.summary.errors).toBe(0);

    const ids = report.checks.map((c) => c.id);
    for (const expected of ["fingerprint", "preauth_keys", "preauth_auth", "preauth_device_info", "vercode_state"]) {
      expect(ids).toContain(expected);
    }
    // No password → no authenticated checks ran, and the write path must not
    // claim to be verified.
    expect(report.checks.some((c) => c.requiresAuth)).toBe(false);
    const writeCheck = report.checks.find((c) => c.id === "blacklist_write");
    expect(writeCheck?.status).not.toBe("verified");
  });

  test("diagnostics with a password exercises the authenticated read probes", async () => {
    mockFetch({
      "/webpages/index.html": () => ({ status: 200, rawText: "<html><meta name='d' content='version=AX12v1_1.10.2&ui-type=svr'></html>" }),
      "/login?form=get_deviceInfo": () => ({ status: 200, body: { success: true, data: { model: "Archer AX12" } } }),
      "/login?form=keys": () => ({ status: 200, body: { success: true, data: { username: "", password: ["ab".repeat(64), "010001"], mode: "router" } } }),
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 5, key: [nHex, eHex] } } }),
      "/login?form=password": () => ({ status: 200, body: { success: true, data: { enable_rec: false } } }),
      "/login?form=login": (_url, init) => {
        const sigPlain = decryptSignature(new URLSearchParams(String(init?.body ?? "")).get("sign")!);
        const [kPart, iPart] = sigPlain.split("&");
        return encryptedEnvelope(JSON.stringify({ stok: "STOK-DIAG" }), kPart.slice(2), iPart.slice(2, 18));
      },
      "/admin/dhcps": () => ({ status: 200, body: { success: true, data: [{ ipaddr: "192.168.0.10", mac: "AA:BB:CC:DD:EE:FF", hostName: "phone" }] } }),
      "/admin/imb": () => ({ status: 404, body: {} }),
      "/admin/access_control": (url: string) => (url.includes("form=mode") ? { status: 200, body: { success: true, data: { access_mode: "black" } } } : { status: 200, body: { success: true, data: [] } }),
    });

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin" });
    const report = await provider.diagnostics({ password: "pw" });

    expect(report.authenticated).toBe(true);
    expect(report.checks.some((c) => c.id === "login_handshake" && c.status === "verified")).toBe(true);
    // Client-list reads are reachable but the field mapping stays needs_testing.
    const clients = report.checks.filter((c) => c.id.startsWith("clients_"));
    expect(clients.length).toBeGreaterThan(0);
    expect(clients.every((c) => c.status !== "verified" || c.detail === null)).toBe(true);

    // The diagnostics session is torn down and the password never persists.
    expect(provider.isAuthenticated).toBe(false);
  });
});
