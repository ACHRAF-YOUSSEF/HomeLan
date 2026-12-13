import { afterEach, describe, expect, test } from "bun:test";
import { EngineClient, EngineError, MIN_ENGINE_TOKEN_LEN } from "../src/services/engine-client";

/**
 * Unit checks for the engine HTTP client against a mocked global fetch.
 * The wire contracts come from crates/homelan-engine/src/api.rs.
 */

const TOKEN = "t".repeat(MIN_ENGINE_TOKEN_LEN);
const BASE = "http://engine.test:8787";

type Call = { url: string; method: string; headers: Headers; body: string | undefined };
let calls: Call[] = [];
const realFetch = globalThis.fetch;

function mockFetch(handler: (call: Call) => Response | Promise<Response>): void {
  calls = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const call: Call = {
      url: String(input),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers as Record<string, string> | undefined),
      body: typeof init?.body === "string" ? init.body : undefined,
    };
    calls.push(call);
    return handler(call);
  }) as typeof fetch;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

function client(): EngineClient {
  return new EngineClient({ url: BASE, token: TOKEN });
}

describe("EngineClient configuration", () => {
  test("is unconfigured without URL, token, or with a short token", () => {
    expect(new EngineClient().configured).toBe(false);
    expect(new EngineClient({ url: BASE }).configured).toBe(false);
    expect(new EngineClient({ url: BASE, token: "short" }).configured).toBe(false);
    expect(new EngineClient({ url: "not-a-url", token: TOKEN }).configured).toBe(false);
    expect(client().configured).toBe(true);
  });

  test("unconfigured calls fail honestly without touching the network", async () => {
    mockFetch(() => jsonResponse({}));
    const bare = new EngineClient();
    const caught = await bare.discover("192.168.1.0/24", 1).then(
      () => null,
      (error: unknown) => error,
    );
    expect(caught).toBeInstanceOf(EngineError);
    expect((caught as EngineError).kind).toBe("unconfigured");
    expect(calls).toHaveLength(0);
  });
});

describe("EngineClient endpoints", () => {
  test("discover posts the scan request with bearer auth and passes the result through", async () => {
    const result = { subnet: "192.168.1.0/24", scanned_at: "2026-12-12T00:00:00Z", device_count: 1, devices: [{ ip: "192.168.1.7" }] };
    mockFetch(() => jsonResponse(result));
    const got = await client().discover("192.168.1.0/24", 2);
    expect(got).toEqual(result);
    expect(calls).toHaveLength(1);
    const call = calls[0];
    expect(call.url).toBe(`${BASE}/v1/scan`);
    expect(call.method).toBe("POST");
    expect(call.headers.get("Authorization")).toBe(`Bearer ${TOKEN}`);
    expect(JSON.parse(call.body ?? "{}")).toEqual({ subnet: "192.168.1.0/24", timeout_seconds: 2 });
  });

  test("info maps the engine's snake_case interfaces onto the shared shape", async () => {
    mockFetch(() =>
      jsonResponse({
        local_ip: "10.0.0.5",
        gateway: { address: "10.0.0.1", interface: "eth0" },
        interfaces: [{ name: "eth0", address: "10.0.0.5", netmask: "255.255.255.0" }],
      }),
    );
    const info = await client().info();
    expect(info.localIp).toBe("10.0.0.5");
    expect(info.gateway).toEqual({ address: "10.0.0.1", interface: "eth0" });
    expect(info.interfaces).toHaveLength(1);
    expect(calls[0].url).toBe(`${BASE}/v1/interfaces`);
  });

  test("ports joins and dedupes the port list into the engine's comma syntax", async () => {
    mockFetch(() => jsonResponse({ host: "10.0.0.1", timeout_seconds: 1, duration_ms: 5, open_count: 1, results: [{ port: 22, open: true }] }));
    const got = await client().ports({ host: "10.0.0.1", ports: [22, 80, 22], timeoutSeconds: 1 });
    expect(got.open_count).toBe(1);
    expect(JSON.parse(calls[0].body ?? "{}")).toEqual({ host: "10.0.0.1", ports: "22,80", timeout_seconds: 1 });
  });

  test("watch lifecycle calls unwrap the {status} envelope", async () => {
    const status = { phase: "running", subnet: "192.168.1.0/24", interval_seconds: 5, timeout_seconds: 2, last_scan_at: null, last_error: null, last_scan: null };
    mockFetch((call) => {
      expect(call.url).toBe(`${BASE}/v1/watch/start`);
      expect(JSON.parse(call.body ?? "{}")).toEqual({ subnet: "192.168.1.0/24", interval_seconds: 5, timeout_seconds: 2 });
      return jsonResponse({ status });
    });
    const got = await client().watchStart({ subnet: "192.168.1.0/24", intervalSeconds: 5, timeoutSeconds: 2 });
    expect(got.phase).toBe("running");
  });

  test("anomalies GETs the anomaly feed and passes the envelope through", async () => {
    const payload = {
      anomalies: [
        {
          key: "ip_conflict:192.168.1.5",
          kind: "ip_conflict",
          summary: "two MAC addresses claimed 192.168.1.5 within 10 minutes",
          detail: "…",
          confidence: "medium",
          first_at: "2026-12-13T10:00:00.000Z",
          last_at: "2026-12-13T10:01:00.000Z",
          count: 2,
          evidence: {
            ip: "192.168.1.5",
            mac_a: "aa:bb:cc:dd:ee:ff",
            mac_b: "11:22:33:44:55:66",
            observed_via: "engine_capture",
          },
        },
      ],
      count: 1,
      visibility_note: "datalink capture sees broadcast/multicast and this host's own unicast only",
    };
    mockFetch((call) => {
      expect(call.method).toBe("GET");
      expect(call.url).toBe(`${BASE}/v1/anomalies`);
      return jsonResponse(payload);
    });
    const got = await client().anomalies();
    expect(got.count).toBe(1);
    expect(got.anomalies[0].key).toBe("ip_conflict:192.168.1.5");
    expect(got.anomalies[0].confidence).toBe("medium");
    expect(got.visibility_note).toBe(payload.visibility_note);
  });
});

describe("EngineClient failure modes", () => {
  test("surfaces engine error envelopes with status and code", async () => {
    mockFetch(() => jsonResponse({ error: { code: "invalid_subnet", message: "not a CIDR" } }, 400));
    const caught = await client().discover("nope", 1).then(
      () => null,
      (error: unknown) => error,
    );
    expect(caught).toBeInstanceOf(EngineError);
    const engineError = caught as EngineError;
    expect(engineError.kind).toBe("http");
    expect(engineError.status).toBe(400);
    expect(engineError.engineCode).toBe("invalid_subnet");
    expect(engineError.message).toBe("not a CIDR");
  });

  test("treats network failures as unreachable", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    const caught = await client().health().then(
      () => null,
      (error: unknown) => error,
    );
    expect(caught).toBeInstanceOf(EngineError);
    expect((caught as EngineError).kind).toBe("unreachable");
  });

  test("treats non-JSON success bodies as malformed", async () => {
    mockFetch(() => new Response("gateway timeout", { status: 200 }));
    const caught = await client().watchStatus().then(
      () => null,
      (error: unknown) => error,
    );
    expect(caught).toBeInstanceOf(EngineError);
    expect((caught as EngineError).kind).toBe("malformed");
  });
});