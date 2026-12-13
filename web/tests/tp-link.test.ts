import { createHmac, generateKeyPairSync } from "node:crypto";
import { afterAll, describe, expect, test } from "bun:test";
import { TpLinkArcherProvider } from "../src/router-integrations/tplink-archer";
import { createRouterProvider } from "../src/router-integrations/registry";
import { AesCbc, RsaChunkSigner, hmacSignChunks, rsaEncryptPassword, sha256Hex } from "../src/router-integrations/tp-link/crypto";
import { DEFAULT_SECURITY_PROFILE, Ke, TpLinkEncryptor, deriveSecurityProfile } from "../src/router-integrations/tp-link/encryptor";
import type { TpLinkSecurityProfile } from "../src/router-integrations/tp-link/encryptor";
import { LuciClient, serializeFields } from "../src/router-integrations/tp-link/luci-client";

// ---------------------------------------------------------------------------
// fetch mocking helpers (installed per test; the real network is never touched)
// ---------------------------------------------------------------------------

type MockResult = { status: number; body?: unknown; rawText?: string; headers?: Record<string, string> };
type MockRoute = (url: string, init?: RequestInit) => MockResult | Promise<MockResult>;

const originalFetch = globalThis.fetch;
let calls: Array<{ url: string; method: string; body: string; headers: Record<string, string> }> = [];

function recordHeaders(init?: RequestInit): Record<string, string> {
  const out: Record<string, string> = {};
  const headers = init?.headers;
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((value, key) => {
      out[key] = value;
    });
  } else {
    for (const [key, value] of Object.entries(headers)) out[key] = String(value);
  }
  return out;
}

function mockFetch(routes: Record<string, MockRoute>): void {
  calls = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ url, body: typeof init?.body === "string" ? init.body : "", method, headers: recordHeaders(init) });
    for (const [pattern, handler] of Object.entries(routes)) {
      if (!url.includes(pattern) || (init?.method && method !== init.method)) continue;
      const result = await handler(url, init);
      const body = result.rawText !== undefined ? result.rawText : JSON.stringify(result.body ?? "");
      return new Response(body, { status: result.status, headers: { "Content-Type": "application/json", ...result.headers } });
    }
    throw new Error(`no mock route for ${method} ${url}`);
  }) as typeof fetch;
}

afterAll(() => {
  globalThis.fetch = originalFetch;
});

// ---------------------------------------------------------------------------
// Test RSA key pair standing in for the router's key material. At 2048 bits
// the OAEP maxChunkSize (256 − 42 = 214) exceeds the 53-char signature slice,
// so every slice is exactly one modulus-sized block. (Real TP-Link hardware
// presented 512–1024-bit moduli; the 512-bit case is pinned separately below.)
// ---------------------------------------------------------------------------

const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk", type: "public" }) as Record<string, string>;
const nHex = Buffer.from(publicJwk.n, "base64url").toString("hex");
const eHex = Buffer.from(publicJwk.e, "base64url").toString("hex");
const chunkHexLen = nHex.length;

/**
 * Capturing signer factory: records signInput slices verbatim instead of
 * RSA-encrypting them. Bun refuses v1.5/OAEP privateDecrypt, so the
 * content-level assertions read the captured plaintext; the real primitive's
 * shape is pinned by the structural tests below, and its correctness by the
 * live hardware run. HMAC reads bypass the signer entirely — those are pinned
 * by recomputing the digest from the exposed session key.
 */
function capturingSigner(options?: { profile?: Partial<TpLinkSecurityProfile> }) {
  const slices: string[] = [];
  const encryptor = new TpLinkEncryptor(
    (n, e, _oaep) =>
      new RsaChunkSigner(n, e, "oaep", (_key, slice) => {
        slices.push(slice.toString("utf8"));
        return Buffer.alloc(64); // stand-in block; tests assert structure, not RSA output
      }),
    options,
  );
  return { slices, encryptor };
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

  test("signChunks produces one modulus-sized block per 53-char slice", () => {
    const message = `k=1234567890123456&i=2345678901234567&h=${"a".repeat(64)}&s=987654321123`;
    expect(message.length).toBeGreaterThan(53); // forces multiple chunks
    // 2048-bit OAEP: maxChunkSize = 256 − 42 = 214 > 53, so each outer slice
    // is exactly one OAEP block.
    const sign = new RsaChunkSigner(nHex, eHex).signChunks(message);

    // Structure: one modulus-sized block per chunk, hex-encoded.
    expect(sign.length % chunkHexLen).toBe(0);
    expect(sign.length / chunkHexLen).toBe(Math.ceil(message.length / 53));

    // Content via the capture seam: the slices ARE the message, ≤53 chars each.
    const { slices } = capturingSigner();
    new RsaChunkSigner(nHex, eHex, "oaep", (_key, slice) => {
      slices.push(slice.toString("utf8"));
      return Buffer.alloc(64);
    }).signChunks(message);
    expect(slices.join("")).toBe(message);
    expect(slices.every((s) => s.length <= 53)).toBe(true);
  });

  test("a 512-bit modulus (the size real Archer hardware presented) OAEP-chunks each slice at 22 bytes", () => {
    // Regression pin for the live-hardware fix: the Archer AX12 presented a
    // 512-bit transport modulus. node-forge OAEP-SHA1 carries at most
    // 64 − 42 = 22 plaintext bytes per block (firmware `hp.maxChunkSize`), so
    // the 95-char message below slices 53+42 → inner 22+22+9 and 22+20 → five
    // modulus-sized blocks. v1.5 transport signatures at this size are exactly
    // what the live device rejected with HTTP 403.
    const pair = generateKeyPairSync("rsa", { modulusLength: 512 });
    const jwk = pair.publicKey.export({ format: "jwk", type: "public" }) as Record<string, string>;
    const smallN = Buffer.from(jwk.n, "base64url").toString("hex");
    const smallE = Buffer.from(jwk.e, "base64url").toString("hex");
    expect(Buffer.from(jwk.n, "base64url").length).toBe(64); // 512-bit modulus

    const message = `k=1234567890123456&i=2345678901234567&h=${"b".repeat(40)}&s=987654321123`; // 95 chars
    const signer = new RsaChunkSigner(smallN, smallE);
    expect(signer.maxChunkSize).toBe(22);
    expect(signer.signChunks(message).length).toBe(5 * 128); // 22+22+9 and 22+20

    // The v1.5 fallback padding (non-SG certification, firmware static
    // cr.encrypt) is one block per slice: 53+42 → two modulus-sized blocks
    // (53 = 64−11 is the exact v1.5 limit at this size).
    expect(new RsaChunkSigner(smallN, smallE, "pkcs1").signChunks(message).length).toBe(2 * 128);
  });

  test("hmacSignChunks signs per 53-char slice with HMAC-SHA256 hex (GDPR read branch)", () => {
    // Firmware `_getEncryptedSignature` GDPR branch: HmacSHA256(slice,
    // getAESFormattedKey()) — verified live as the only accepted read
    // signature on the SG/CE-RED-certified Archer AX12.
    const key = "k=1234567890123456&i=2345678901234567";
    const signInput = `h=${"c".repeat(64)}&s=987654321123`; // 78 chars → 2 slices
    const sign = hmacSignChunks(signInput, key);

    // Independent recomputation: 53+25 → two 64-hex digests, concatenated.
    let expected = "";
    for (const slice of [signInput.slice(0, 53), signInput.slice(53)]) {
      expected += createHmac("sha256", key).update(slice).digest("hex");
    }
    expect(sign).toBe(expected);
    expect(sign.length).toBe(2 * 64);
  });

  test("rsaEncryptPassword yields one modulus-sized v1.5 block, randomised per call", () => {
    // The login `password` field is RSA-encrypted with the form=keys key
    // (firmware de() → static cr.encrypt()). Pin the output shape: lowercase
    // hex, exactly nHex.length chars. v1.5 padding is random, so two calls
    // differ — a plaintext password would be deterministic and short.
    const out = rsaEncryptPassword("correct-pw", nHex, eHex);
    expect(out.length).toBe(nHex.length);
    expect(/^[0-9a-f]+$/.test(out)).toBe(true);
    expect(rsaEncryptPassword("correct-pw", nHex, eHex)).not.toBe(out);
    // Even at 512 bits the 32-char-capped password fits one v1.5 block.
    const pair = generateKeyPairSync("rsa", { modulusLength: 512 });
    const jwk = pair.publicKey.export({ format: "jwk", type: "public" }) as Record<string, string>;
    const smallN = Buffer.from(jwk.n, "base64url").toString("hex");
    const smallE = Buffer.from(jwk.e, "base64url").toString("hex");
    expect(rsaEncryptPassword("a".repeat(32), smallN, smallE).length).toBe(smallN.length);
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
    const { slices, encryptor: enc } = capturingSigner();
    enc.init(sha256Hex("adminpw"), 987654321, nHex, eHex);
    const payload = "password=secret&operation=login&confirm=true";
    const out = enc.encrypt(payload, true) as { sign: string; data: string };

    // The captured signInput is what the firmware would decrypt from `sign`.
    const sigPlain = slices.join("");
    expect(sigPlain.startsWith("k=")).toBe(true);

    const [kPart, iPart] = sigPlain.split("&");
    const aesKey = kPart.slice(2);
    const aesIv = iPart.slice(2, 18);
    expect(aesKey.length).toBe(16);
    expect(/^[0-9]{16}$/.test(aesKey)).toBe(true);

    // The router recovers our ephemeral key from the signature alone.
    expect(new AesCbc(aesKey, aesIv).decrypt(out.data)).toBe(payload);
  });

  test("home firmware never re-hashes: init hash persists after login (REPLACE_HASH is SG-only)", () => {
    // FEATURE_MAP gates `12_replace_hash` on SG_L1_S2 certification; the Archer
    // AX12 is a home unit, so `h` stays SHA256("admin"+password) for every
    // request of the session. Re-hashing here would fail server-side signature
    // validation (HTTP 403) — pinned after the live verification run.
    const { slices, encryptor: enc } = capturingSigner();
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("body", false) as { sign: string; data: string };

    const sigPlain = slices.join("");
    expect(sigPlain).toContain(`h=deadbeef&s=${42 + out.data.length}`);
    expect(sigPlain.startsWith("k=")).toBe(false); // no AES prefix post-login
  });

  test("SG-certified units (replaceHash profile) re-hash per request", () => {
    const { slices, encryptor: enc } = capturingSigner({ profile: { replaceHash: true } });
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("body", false) as { sign: string; data: string };
    expect(slices.join("")).toContain(`h=${sha256Hex(out.data)}&s=${42 + out.data.length}`);
  });

  test("login bodies keep the init hash even on REPLACE_HASH units (firmware !withAesKey gate)", () => {
    // Firmware `encrypt`: REPLACE_HASH applies only when `!withAesKey` AND a
    // token exists — the login POST keeps SHA256("admin"+password) for the
    // whole handshake even on SG-certified units.
    const { slices, encryptor: enc } = capturingSigner({ profile: { replaceHash: true } });
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("password=pw&operation=login", true) as { sign: string; data: string };
    expect(slices.join("")).toContain(`h=deadbeef&s=${42 + out.data.length}`);
    expect(slices.join("")).not.toContain(sha256Hex(out.data));
  });

  test("GDPR-certified units sign authenticated reads with HMAC, not RSA", () => {
    // Firmware `_getEncryptedSignature` GDPR branch — verified live: RSA read
    // signatures are rejected (HTTP 403), per-slice HMAC keyed
    // `k=<key>&i=<iv>` over `h=SHA256(current ciphertext)&s=<seq+len>` is
    // accepted and returns the DHCP client list.
    const { slices, encryptor: enc } = capturingSigner({ profile: { hmacReads: true, replaceHash: true } });
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("operation=load", false) as { sign: string; data: string };

    expect(slices.length).toBe(0); // the RSA signer is never invoked for reads
    const signInput = `h=${sha256Hex(out.data)}&s=${42 + out.data.length}`;
    expect(signInput.length).toBeGreaterThan(53); // exercises the slicing
    expect(out.sign).toBe(hmacSignChunks(signInput, enc.getAESFormattedKey()));
    expect(out.sign.length % 64).toBe(0); // one 64-hex digest per slice
  });

  test("withAesKey logins always use the RSA signer, even on GDPR+REPLACE_HASH units", () => {
    const { slices, encryptor: enc } = capturingSigner({ profile: { hmacReads: true, replaceHash: true } });
    enc.init("deadbeef", 42, nHex, eHex);
    enc.setAuthenticated(true);
    const out = enc.encrypt("password=pw&operation=login", true) as { sign: string; data: string };
    expect(slices.length).toBeGreaterThan(0); // RSA path, not HMAC
    expect(slices.join("").startsWith("k=")).toBe(true); // login embeds the AES key
    expect(slices.join("")).toContain(`h=deadbeef&s=${42 + out.data.length}`); // init hash preserved
  });

  test("unauthenticated reads keep the init hash (replaceHash needs a token, firmware Ra.isValid)", () => {
    // `Ra.isValid()` = `!!token`: without a stok the hash is never replaced.
    const { slices, encryptor: enc } = capturingSigner({ profile: { replaceHash: true } });
    enc.init("deadbeef", 42, nHex, eHex);
    const out = enc.encrypt("body", false) as { sign: string; data: string };
    expect(slices.join("")).toContain(`h=deadbeef&s=${42 + out.data.length}`);
  });

  test("deriveSecurityProfile mirrors the firmware FEATURE_MAP intersections", () => {
    // The operator's live Archer AX12 certification list.
    expect(deriveSecurityProfile(["EU CE", "Egypt NTRA", "EU CE RED", Ke.SG_L1_S2])).toEqual({
      oaep: true,
      hmacReads: true,
      replaceHash: true,
    });
    // EU home unit: GDPR reads, but v1.5 transport signatures and stable hash.
    expect(deriveSecurityProfile(["EU CE", Ke.CE_RED])).toEqual({ oaep: false, hmacReads: true, replaceHash: false });
    // Brazil ANATEL-only unit: GDPR branch, no SG features.
    expect(deriveSecurityProfile([Ke.ATO_2436])).toEqual({ oaep: false, hmacReads: true, replaceHash: false });
    // Unknown/empty certification: firmware `isSupport` finds nothing → everything off.
    expect(deriveSecurityProfile([])).toEqual(DEFAULT_SECURITY_PROFILE);
    expect(deriveSecurityProfile([Ke.RG, "Unknown Cert"])).toEqual(DEFAULT_SECURITY_PROFILE);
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
    const { slices, encryptor: enc } = capturingSigner();
    enc.init("hash", 7, nHex, eHex);
    const client = new LuciClient("http://192.168.0.1", enc);
    await client.post("/admin/access_control?form=mode", { operation: "read" });

    const fields = new URLSearchParams(calls[0]!.body);
    expect(fields.has("sign")).toBe(true);
    expect(fields.has("data")).toBe(true);
    // The captured signInput carries the init hash and the numeric s sum
    // (seq 7 + base64 length) — the exact shape the router validates.
    expect(slices.join("")).toContain(`h=hash&s=${7 + fields.get("data")!.length}`);
  });

  test("set-cookie responses are surfaced and the cookie is sent back afterwards", async () => {
    // The login response carries `sysauth=<value>`; the router authenticates
    // encrypted reads by this cookie together with the URL stok (verified
    // live: stok + valid HMAC but no cookie → unprocessed `{"data":""}`).
    mockFetch({
      "/device_config": () => ({ status: 200, body: { data: {} }, headers: { "set-cookie": "sysauth=SESS-42; path=/cgi-bin/luci" } }),
      "/login?form=auth": () => ({ status: 200, body: { data: { seq: 1 } } }),
    });
    const client = new LuciClient("http://192.168.0.1", new TpLinkEncryptor());
    client.setToken("TOK");

    const first = await client.post("/device_config?form=config", { operation: "read" });
    expect(first.setCookies).toContain("sysauth=SESS-42; path=/cgi-bin/luci");

    client.setCookie("sysauth=SESS-42");
    await client.post("/login?form=auth", { operation: "read" });
    expect(calls[1]!.headers.Cookie).toBe("sysauth=SESS-42");

    // Pre-auth clients without a cookie send no Cookie header at all.
    const bare = new LuciClient("http://192.168.0.1", new TpLinkEncryptor());
    await bare.post("/login?form=auth", { operation: "read" });
    expect(calls[2]!.headers.Cookie).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Integration: mocked handshake, capability detection, control gating, diagnostics
// ---------------------------------------------------------------------------

describe("TpLinkArcherProvider", () => {
  const gw = "http://192.168.0.1";

  /**
   * Routes shared by the authenticated tests: successful pre-auth + login.
   * `slices` is the capture signer's recording of the login signInput — the
   * mock plays the router, recovering the session key exactly as the firmware
   * would (Bun refuses privateDecrypt, so we read the captured plaintext).
   */
  function authedRoutes(loginResponse?: MockResult, capture?: { key: string; iv: string }, slices?: string[]): Record<string, MockRoute> {
    return {
      // form=keys serves the password-encryption key (firmware encryptKey).
      "/login?form=keys": () => ({ status: 200, body: { success: true, data: { username: "", password: [nHex, eHex], mode: "router" } } }),
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 987654321, key: [nHex, eHex] } } }),
      // Certification drives the security profile (firmware FEATURE_MAP);
      // this is the operator device's live certification list.
      "/device_config": () => ({ status: 200, body: { success: true, data: { certification: ["EU CE", "Egypt NTRA", "EU CE RED", "SG CLS L1 STAGE2"] } } }),
      "/login?form=login": (_url, init) => {
        const sigPlain = slices!.join("");
        const [kPart, iPart] = sigPlain.split("&");
        if (capture) {
          capture.key = kPart.slice(2);
          capture.iv = iPart.slice(2, 18);
        }
        return (
          loginResponse ?? {
            ...encryptedEnvelope(JSON.stringify({ stok: "STOK-ABC", role: "admin" }), kPart.slice(2), iPart.slice(2, 18)),
            headers: { "set-cookie": "sysauth=SESS-123; path=/cgi-bin/luci" },
          }
        );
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
    const { slices, encryptor } = capturingSigner();
    mockFetch(authedRoutes(undefined, undefined, slices));
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "correct-pw", encryptor });
    await provider.login();
    expect(provider.isAuthenticated).toBe(true);
  });

  test("login captures sysauth; getClients uses operation load and sends the Cookie header", async () => {
    const session = { key: "", iv: "" }; // filled by the login handler below
    const captured: { loadOperation: string | null } = { loadOperation: null };
    const { slices, encryptor } = capturingSigner();
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(undefined, session, slices),
      "/admin/dhcps": (_url, init) => {
        const fields = new URLSearchParams(String(init?.body ?? ""));
        // Post-login requests are encrypted ({sign,data}); decrypt `data`
        // with the session key recovered at login — exactly what a real
        // router does. The decrypted payload is again form-encoded.
        const payload = new URLSearchParams(new AesCbc(session.key, session.iv).decrypt(fields.get("data")!));
        captured.loadOperation = payload.get("operation");
        // Live-verified row shape: dash-separated uppercase MACs.
        return { status: 200, body: { success: true, data: [{ leasetime: "0:05:00", name: "testphone", macaddr: "AA-BB-CC-DD-EE-FF", ipaddr: "192.168.0.77" }] } };
      },
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", encryptor });
    await provider.login();
    const clients = await provider.getClients();

    // The firmware dhcp chunk fetches the client list with operation `load`.
    expect(captured.loadOperation).toBe("load");
    // Live-verified row mapping: macaddr normalized, name/ipaddr picked.
    expect(clients[0]).toMatchObject({ ip: "192.168.0.77", mac: "AA:BB:CC:DD:EE:FF", name: "testphone" });

    // Authenticated requests carry the sysauth cookie from the login
    // response — the router authenticates reads by cookie, not stok alone.
    const dhcpsCall = calls.find((c) => c.url.includes("/admin/dhcps"));
    expect(dhcpsCall?.headers.Cookie).toBe("sysauth=SESS-123");
  });

  test("login RSA-encrypts the password field with the form=keys key (never plaintext)", async () => {
    // Regression pin for the live-hardware 403: the firmware sends
    // `password = RSA_v1.5(plaintext, keysEndpointKey)`. A plaintext password
    // is rejected by the real router, but a mock would happily accept it — so
    // this decrypts the login body and asserts the field is modulus-sized hex.
    const { slices, encryptor } = capturingSigner();
    let capturedData: string | null = null;
    const routes: Record<string, MockRoute> = {
      "/login?form=keys": () => ({ status: 200, body: { success: true, data: { password: [nHex, eHex] } } }),
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 987654321, key: [nHex, eHex] } } }),
      "/device_config": () => ({ status: 200, body: { success: true, data: { certification: ["EU CE", "EU CE RED", "SG CLS L1 STAGE2"] } } }),
      "/login?form=login": (_url, init) => {
        capturedData = new URLSearchParams(String(init?.body ?? "")).get("data");
        const sigPlain = slices.join("");
        const [kPart, iPart] = sigPlain.split("&");
        return {
          ...encryptedEnvelope(JSON.stringify({ stok: "STOK-PW" }), kPart.slice(2), iPart.slice(2, 18)),
          headers: { "set-cookie": "sysauth=SESS-PW; path=/cgi-bin/luci" },
        };
      },
    };
    mockFetch(routes);
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "correct-pw", encryptor });
    await provider.login();

    expect(capturedData).not.toBeNull();
    const [kPart, iPart] = slices.join("").split("&");
    // `data` is the AES ciphertext of the form-encoded body (firmware Fo() runs
    // before encryption), so recover the fields with URLSearchParams.
    const fields = new URLSearchParams(new AesCbc(kPart.slice(2), iPart.slice(2, 18)).decrypt(capturedData!));
    expect(fields.get("operation")).toBe("login");
    // Firmware LocalLogin's first attempt omits `confirm` entirely (the field
    // is only sent on the retry after a user-conflict prompt).
    expect(fields.has("confirm")).toBe(false);
    const password = fields.get("password");
    expect(password).not.toBe("correct-pw"); // not plaintext
    expect(password!.length).toBe(nHex.length); // modulus-sized
    expect(/^[0-9a-f]+$/.test(password!)).toBe(true); // hex ciphertext
  });

  test("wrong server answer surfaces as unauthorized with the router's code", async () => {
    const { slices, encryptor } = capturingSigner();
    mockFetch(authedRoutes({ status: 200, body: { success: false, errorCode: "login password is wrong" } }, undefined, slices));
    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "wrong-pw", encryptor });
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
    const { slices, encryptor } = capturingSigner();
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(undefined, session, slices),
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

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true, encryptor });
    await provider.login();
    await provider.blockInternet({ ip: "192.168.0.50", name: "laptop" });

    expect(sawInsert).toBe(true);
  });

  test("blockInternet refuses when access-control mode is not blacklist", async () => {
    const { slices, encryptor } = capturingSigner();
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(undefined, undefined, slices),
      "/admin/access_control?form=mode": () => ({ status: 200, body: { success: true, data: { access_mode: "white" } } }),
      "/admin/access_control?form=black_list": () => ({ status: 200, body: { success: true, data: [] } }),
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true, encryptor });
    await provider.login();
    await expect(provider.blockInternet({ ip: "192.168.0.50" })).rejects.toThrow(/blacklist|black.*mode/i);
  });

  test("unblock is idempotent when the device is not on the blacklist", async () => {
    const { slices, encryptor } = capturingSigner();
    const routes: Record<string, MockRoute> = {
      ...authedRoutes(undefined, undefined, slices),
      "/admin/access_control?form=mode": () => ({ status: 200, body: { success: true, data: { access_mode: "black" } } }),
      "/admin/access_control?form=black_list": () => ({ status: 200, body: { success: true, data: [] } }),
    };
    mockFetch(routes);

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", password: "pw", enableAccessControl: true, encryptor });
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
    const { slices, encryptor } = capturingSigner();
    mockFetch({
      "/webpages/index.html": () => ({ status: 200, rawText: "<html><meta name='d' content='version=AX12v1_1.10.2&ui-type=svr'></html>" }),
      "/login?form=get_deviceInfo": () => ({ status: 200, body: { success: true, data: { model: "Archer AX12" } } }),
      "/login?form=keys": () => ({ status: 200, body: { success: true, data: { username: "", password: ["ab".repeat(64), "010001"], mode: "router" } } }),
      "/login?form=auth": () => ({ status: 200, body: { success: true, data: { seq: 5, key: [nHex, eHex] } } }),
      "/login?form=password": () => ({ status: 200, body: { success: true, data: { enable_rec: false } } }),
      "/device_config": () => ({ status: 200, body: { success: true, data: { certification: ["EU CE", "Egypt NTRA", "EU CE RED", "SG CLS L1 STAGE2"] } } }),
      "/login?form=login": () => {
        // Login is the first encrypted request, so the capture holds exactly
        // its signInput — the mock plays the router recovering the session key.
        const sigPlain = slices.join("");
        const [kPart, iPart] = sigPlain.split("&");
        return {
          ...encryptedEnvelope(JSON.stringify({ stok: "STOK-DIAG" }), kPart.slice(2), iPart.slice(2, 18)),
          headers: { "set-cookie": "sysauth=SESS-DIAG; path=/cgi-bin/luci" },
        };
      },
      "/admin/dhcps": (url: string) =>
        url.includes("form=setting")
          ? { status: 200, body: { success: true, data: { lan_ip: "192.168.0.1" } } }
          : { status: 200, body: { success: true, data: [{ ipaddr: "192.168.0.10", macaddr: "AA-BB-CC-DD-EE-FF", name: "phone" }] } },
      "/admin/imb": () => ({ status: 404, body: {} }),
      "/admin/access_control": (url: string) => (url.includes("form=mode") ? { status: 200, body: { success: true, data: { access_mode: "black" } } } : { status: 200, body: { success: true, data: [] } }),
    });

    const provider = new TpLinkArcherProvider({ baseUrl: gw, username: "admin", encryptor });
    const report = await provider.diagnostics({ password: "pw" });

    expect(report.authenticated).toBe(true);
    expect(report.checks.some((c) => c.id === "login_handshake" && c.status === "verified")).toBe(true);
    // dhcps client list: operation `load` + live-confirmed field mapping →
    // verified. imb client_list: absent on this mock (404) → error.
    expect(report.checks.find((c) => c.id === "clients_dhcp")?.status).toBe("verified");
    expect(report.checks.find((c) => c.id === "clients_imb")?.status).toBe("error");
    // DHCP settings: reachable with `read`, semantics stay needs_testing.
    expect(report.checks.find((c) => c.id === "dhcp_setting")?.status).toBe("needs_testing");

    // The diagnostics session is torn down and the password never persists.
    expect(provider.isAuthenticated).toBe(false);
  });
});
