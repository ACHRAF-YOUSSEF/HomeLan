import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import { AdGuardHomeProvider } from "../src/dns-integrations/adguard";
import { SUPPORTED_DNS_PROVIDERS, createDnsProvider } from "../src/dns-integrations/registry";
import { DnsError } from "../src/dns-integrations/types";
import { DnsManager } from "../src/services/dns-manager";

// ---------------------------------------------------------------------------
// fetch mocking helpers — exact `METHOD /pathname` routes, installed per
// test; the real network is never touched. Shapes mirror
// docs/adguard-verification.md (verified against adguardhome v1.0.2).
// ---------------------------------------------------------------------------

type MockResult = { status: number; body?: unknown; rawText?: string; headers?: Record<string, string> };
type MockHandler = (url: URL, init?: RequestInit) => MockResult | Promise<MockResult>;

const originalFetch = globalThis.fetch;
let calls: Array<{ url: string; method: string; body: string }> = [];

function mockFetch(routes: Record<string, MockHandler>): void {
  calls = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    calls.push({ url: url.toString(), method, body: typeof init?.body === "string" ? init.body : "" });
    const handler = routes[`${method} ${url.pathname}`];
    if (!handler) throw new Error(`no mock route for ${method} ${url.pathname}`);
    const result = await handler(url, init);
    // rawText models the plain-text answers several /control/* endpoints give
    // ("OK", "OK 12345 rules"); those are served as text/plain, like the real
    // instance — the provider's parser must not try to JSON.parse them.
    const isRaw = result.rawText !== undefined;
    return new Response(isRaw ? result.rawText : JSON.stringify(result.body ?? ""), {
      status: result.status,
      headers: { "Content-Type": isRaw ? "text/plain; charset=utf-8" : "application/json", ...result.headers },
    });
  }) as typeof fetch;
}

function loginRoutes(extra?: Record<string, MockHandler>): Record<string, MockHandler> {
  return {
    "POST /control/login": () => ({
      status: 200,
      body: {},
      headers: { "Set-Cookie": "agh_session=testsession123; HttpOnly; Path=/" },
    }),
    ...extra,
  };
}

function provider(overrides?: { enableWriteControl?: boolean }): AdGuardHomeProvider {
  return new AdGuardHomeProvider({
    baseUrl: "http://dns.test:3000",
    username: "admin",
    password: "secret",
    enableWriteControl: overrides?.enableWriteControl ?? true,
  });
}

afterAll(() => {
  globalThis.fetch = originalFetch;
});

// ---------------------------------------------------------------------------
// Auth: login, session cookie, logout
// ---------------------------------------------------------------------------

describe("AdGuard auth", () => {
  test("login captures the agh_session cookie", async () => {
    mockFetch(loginRoutes());
    const p = provider();
    await p.login();
    expect(p.isAuthenticated).toBe(true);
    const loginCall = calls[0]!;
    expect(loginCall.method).toBe("POST");
    expect(loginCall.url).toContain("/control/login");
    expect(JSON.parse(loginCall.body)).toEqual({ name: "admin", password: "secret" });
  });

  test("wrong credentials surface as unauthorized with httpStatus 401", async () => {
    mockFetch({ "POST /control/login": () => ({ status: 401, body: {} }) });
    const p = provider();
    const error = await p.login().catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("unauthorized");
    expect((error as DnsError).httpStatus).toBe(401);
    expect(p.isAuthenticated).toBe(false);
  });

  test("login without a configured password never hits the network", async () => {
    mockFetch(loginRoutes());
    const p = new AdGuardHomeProvider({ baseUrl: "http://dns.test:3000", username: "admin" });
    const error = await p.login().catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("unauthorized");
    expect(calls.length).toBe(0);
  });

  test("logout is a best-effort GET carrying the session, never fatal", async () => {
    mockFetch({
      "POST /control/login": () => ({
        status: 200,
        body: {},
        headers: { "Set-Cookie": "agh_session=abc123; HttpOnly" },
      }),
      "GET /control/logout": (url) => {
        expect(url.searchParams.toString()).toBe("");
        return { status: 302, rawText: "" };
      },
    });
    const p = provider();
    await p.login();
    await p.logout(); // 302 → ok; must not throw
    expect(p.isAuthenticated).toBe(false);
    const logout = calls.find((c) => c.url.includes("logout"));
    expect(logout?.method).toBe("GET");
  });

  test("logout failures are swallowed (non-fatal teardown)", async () => {
    mockFetch({
      "POST /control/login": () => ({
        status: 200,
        body: {},
        headers: { "Set-Cookie": "agh_session=abc123; HttpOnly" },
      }),
      "GET /control/logout": () => {
        throw new Error("connection reset");
      },
    });
    const p = provider();
    await p.login();
    await p.logout(); // must not throw
    expect(p.isAuthenticated).toBe(false);
  });
});
// ---------------------------------------------------------------------------
// Transport: session replay, 401 re-login, concurrent re-login coalescing
// ---------------------------------------------------------------------------

describe("AdGuard transport", () => {
  test("authenticated requests replay the session cookie", async () => {
    mockFetch({
      "POST /control/login": () => ({
        status: 200,
        body: {},
        headers: { "Set-Cookie": "agh_session=sess999; HttpOnly" },
      }),
      "GET /control/status": (_url, init) => {
        expect((init?.headers as Record<string, string>)["Cookie"]).toBe("agh_session=sess999");
        return { status: 200, body: { version: "v0.107.46", protection_enabled: true, running: true, dns_port: 53, http_port: 3000, start_time: "2026-12-12T00:00:00Z" } };
      },
    });
    const p = provider();
    await p.login();
    const status = await p.serverStatus();
    expect(status.version).toBe("v0.107.46");
    expect(status.protectionEnabled).toBe(true);
    expect(status.running).toBe(true);
    expect(status.dnsPort).toBe(53);
  });

  test("a 401 mid-session triggers exactly one re-login and replay", async () => {
    let logins = 0;
    let statusAttempts = 0;
    mockFetch({
      "POST /control/login": () => {
        logins += 1;
        return {
          status: 200,
          body: {},
          headers: { "Set-Cookie": `agh_session=sess${logins}; HttpOnly` },
        };
      },
      "GET /control/status": (_url, init) => {
        statusAttempts += 1;
        const cookie = (init?.headers as Record<string, string> | undefined)?.["Cookie"] ?? "";
        if (!cookie.endsWith("sess2")) return { status: 401, body: {} };
        return { status: 200, body: { version: "v1", running: true } };
      },
    });
    const p = provider();
    await p.login(); // login #1 → sess1
    const status = await p.serverStatus(); // status sees sess1 → 401 → re-login #2 → sess2 → replay ok
    expect(status.version).toBe("v1");
    expect(logins).toBe(2);
    expect(statusAttempts).toBe(2);
  });

  test("a failed re-login surfaces the error instead of looping", async () => {
    mockFetch({
      "POST /control/login": () => ({
        status: 200,
        body: {},
        headers: { "Set-Cookie": "agh_session=sess1; HttpOnly" },
      }),
      "GET /control/status": () => ({ status: 401, body: {} }),
    });
    const p = provider();
    await p.login();
    // Every request 401s; the retry path must re-login at most once more.
    const error = await p.serverStatus().catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("unauthorized");
    expect(calls.filter((c) => c.url.includes("status")).length).toBe(2);
    expect(calls.filter((c) => c.url.includes("login")).length).toBe(2);
  });

  test("concurrent requests share a single re-login (no race)", async () => {
    let logins = 0;
    let rounds = 0;
    mockFetch({
      "POST /control/login": () => {
        logins += 1;
        return {
          status: 200,
          body: {},
          headers: { "Set-Cookie": `agh_session=sess${logins}; HttpOnly` },
        };
      },
      "GET /control/querylog": (_url, init) => {
        rounds += 1;
        const cookie = (init?.headers as Record<string, string> | undefined)?.["Cookie"] ?? "";
        // Stale session → 401 for both racers; after the shared re-login both replay fine.
        if (!cookie.endsWith("sess2")) return { status: 401, body: {} };
        return { status: 200, body: { data: [] } };
      },
    });
    const p = provider();
    await p.login(); // sess1
    const [a, b] = await Promise.all([p.getQueryLog({}), p.getQueryLog({})]);
    expect(a).toEqual([]);
    expect(b).toEqual([]);
    // One initial login + ONE coalesced re-login, even though two 401s raced.
    expect(logins).toBe(2);
    expect(rounds).toBe(4); // 2 stale attempts + 2 replays
  });
});

// ---------------------------------------------------------------------------
// Capability probes: 404/405 = absent, anything else that answers = present,
// 5xx propagates (a broken subsystem must never masquerade as a missing one).
// ---------------------------------------------------------------------------

/** Every probe endpoint answering 200 with plausible minimal payloads. */
function allPresentRoutes(overrides?: Record<string, MockResult | MockHandler>): Record<string, MockHandler> {
  const base: Record<string, MockHandler> = {
    "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
    "GET /control/querylog": () => ({ status: 200, body: { data: [] } }),
    "GET /control/clients": () => ({ status: 200, body: { clients: {} } }),
    "GET /control/filtering/status": () => ({ status: 200, body: { filters: [], whitelist_filters: null, user_rules: [], interval: 24, enabled: true } }),
    "GET /control/rewrite/list": () => ({ status: 200, body: [] }),
    "GET /control/access/list": () => ({ status: 200, body: { allowed_clients: [], disallowed_clients: [], blocked_hosts: [] } }),
    "GET /control/blocked_services/all": () => ({ status: 200, body: [] }),
    "GET /control/stats/config": () => ({ status: 200, body: { interval: 24, rotation: "24h" } }),
  };
  for (const [key, value] of Object.entries(overrides ?? {})) {
    base[key] = typeof value === "function" ? value : () => value;
  }
  return base;
}

describe("AdGuard capabilities", () => {
  test("a fully-featured instance reports every capability", async () => {
    mockFetch(allPresentRoutes());
    const p = provider();
    await p.login();
    const caps = await p.capabilities();
    expect(caps).toEqual({
      queryLog: true,
      clients: true,
      filtering: true,
      rewrites: true,
      accessList: true,
      blockedServices: true,
      stats: true,
    });
    // The query-log probe asks for exactly one entry.
    expect(calls.find((c) => c.url.includes("querylog"))?.url).toContain("limit=1");
  });

  test("a 404 on one endpoint marks only that capability absent", async () => {
    mockFetch(allPresentRoutes({ "GET /control/blocked_services/all": { status: 404, rawText: "Not Found" } }));
    const p = provider();
    await p.login();
    const caps = await p.capabilities();
    expect(caps.blockedServices).toBe(false);
    expect(caps.queryLog).toBe(true);
    expect(caps.filtering).toBe(true);
  });

  test("a 405 also counts as absent", async () => {
    mockFetch(allPresentRoutes({ "GET /control/access/list": { status: 405, rawText: "Method Not Allowed" } }));
    const p = provider();
    await p.login();
    const caps = await p.capabilities();
    expect(caps.accessList).toBe(false);
    expect(caps.rewrites).toBe(true);
  });

  test("a 500 propagates — a broken subsystem is never reported as missing", async () => {
    mockFetch(allPresentRoutes({ "GET /control/filtering/status": { status: 500, body: { error: "boom" } } }));
    const p = provider();
    await p.login();
    const error = await p.capabilities().catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("bad_response");
    expect((error as DnsError).httpStatus).toBe(500);
  });
});

// ---------------------------------------------------------------------------
// Reads: query log, clients, filtering status, rewrites, access list, check_host
// ---------------------------------------------------------------------------

describe("AdGuard reads", () => {
  test("query log builds limit/older_than/search/repeatable-reason params (never status)", async () => {
    let seenUrl = "";
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/querylog": (url) => {
        seenUrl = url.toString();
        return { status: 200, body: { data: [] } };
      },
    });
    const p = provider();
    await p.login();
    await p.getQueryLog({ limit: 50, olderThan: "2026-12-12T10:00:00Z", search: "ads", reasons: ["Blocked", "Modified"] });
    const url = new URL(seenUrl);
    expect(url.searchParams.get("limit")).toBe("50");
    expect(url.searchParams.get("older_than")).toBe("2026-12-12T10:00:00Z");
    expect(url.searchParams.get("search")).toBe("ads");
    expect(url.searchParams.getAll("reason")).toEqual(["Blocked", "Modified"]);
    // The instance's own `status` param is deliberately never sent (verified
    // live: the official UI does not use it either).
    expect(url.searchParams.get("status")).toBeNull();
  });

  test("query log maps entries defensively (missing client_info, null whitelist, etc.)", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/querylog": () => ({
        status: 200,
        body: {
          data: [
            {
              time: "2026-12-12T10:00:01Z",
              client: "192.168.1.50",
              client_info: { name: "laptop" },
              client_proto: "UDP",
              question: { name: "ads.example.com", type: "A", class: "INTERNET" },
              status: "answered",
              reason: "None",
              answer: ["1.2.3.4"],
              cached: true,
              elapsedMs: 12,
              upstream: "https://dns.quad9.net/dns-query",
              rules: [{ filter_list_id: 3, text: "||ads.example.com^" }],
              answer_dnssec: "Secure",
            },
            { time: "2026-12-12T10:00:00Z", client: "192.168.1.51" }, // sparse entry
          ],
        },
      }),
    });
    const p = provider();
    await p.login();
    const entries = await p.getQueryLog({});
    expect(entries.length).toBe(2);
    expect(entries[0]).toMatchObject({
      client: "192.168.1.50",
      clientName: "laptop",
      question: { name: "ads.example.com", type: "A" },
      reason: "None",
      answers: ["1.2.3.4"],
      cached: true,
      elapsedMs: 12,
      rules: [{ filterListId: 3, text: "||ads.example.com^" }],
    });
    expect(entries[1]!.clientName).toBeNull();
    expect(entries[1]!.answers).toEqual([]);
    expect(entries[1]!.rules).toEqual([]);
  });

  test("query log clamps limit into [1, 5000] and defaults to 100", async () => {
    const limits: string[] = [];
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/querylog": (url) => {
        limits.push(url.searchParams.get("limit")!);
        return { status: 200, body: { data: [] } };
      },
    });
    const p = provider();
    await p.login();
    await p.getQueryLog({ limit: 0 });
    await p.getQueryLog({ limit: 99999 });
    await p.getQueryLog({});
    expect(limits).toEqual(["1", "5000", "100"]);
  });

  test("clients map from the keyed object with defaults for absent fields", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/clients": () => ({
        status: 200,
        body: {
          clients: {
            "homelan-test-device": {
              name: "homelan-test-device",
              ids: ["192.168.1.77"],
              tags: ["family"],
              filtering_enabled: true,
              use_global_settings: false,
              upstreams: ["https://dns.quad9.net/dns-query"],
              safe_search: { enabled: true, bing: true },
              blocked_services: null, // instance stores an empty list as null
            },
          },
        },
      }),
    });
    const p = provider();
    await p.login();
    const clients = await p.getClients();
    expect(clients.length).toBe(1);
    expect(clients[0]).toMatchObject({
      name: "homelan-test-device",
      ids: ["192.168.1.77"],
      tags: ["family"],
      useGlobalSettings: false,
      upstreams: ["https://dns.quad9.net/dns-query"],
      blockedServices: [],
    });
    expect(clients[0]!.safeSearch.bing).toBe(true);
    expect(clients[0]!.safeSearch.google).toBe(false);
    expect(clients[0]!.blockedServicesTimeZone).toBe("UTC");
  });

  test("filtering status tolerates null whitelist_filters and missing interval", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/filtering/status": () => ({
        status: 200,
        body: {
          filters: [
            { url: "https://adaway.org/hosts.txt", name: "AdAway", enabled: true, rules_count: 70000, id: 1, last_updated: "2026-12-11T00:00:00Z" },
            { name: "no-url-entry-is-dropped" },
          ],
          whitelist_filters: null,
          user_rules: ["||test-homelan.local^$client='homelan-host-key'"],
        },
      }),
    });
    const p = provider();
    await p.login();
    const status = await p.getFilteringStatus();
    expect(status.blocklists.length).toBe(1);
    expect(status.blocklists[0]).toMatchObject({ url: "https://adaway.org/hosts.txt", rulesCount: 70000, id: 1 });
    expect(status.allowlists).toEqual([]);
    expect(status.userRules).toEqual(["||test-homelan.local^$client='homelan-host-key'"]);
    expect(status.interval).toBe(0); // absent interval is reported as 0, never guessed
    expect(status.enabled).toBe(true);
  });

  test("rewrites parse the PLAIN array and read the kill switch separately", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/rewrite/list": () => ({
        status: 200,
        body: [{ domain: "test-homelan.local", answer: "192.168.1.10", enabled: true }],
      }),
      "GET /control/rewrite/settings": () => ({ status: 200, body: { enabled: false } }),
    });
    const p = provider();
    await p.login();
    const rewrites = await p.getRewrites();
    expect(rewrites.rewrites).toEqual([{ domain: "test-homelan.local", answer: "192.168.1.10", enabled: true }]);
    expect(rewrites.enabled).toBe(false); // kill switch is off even though the entry exists
  });

  test("rewrites report enabled=false when the settings endpoint is absent (404)", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/rewrite/list": () => ({ status: 200, body: [] }),
      "GET /control/rewrite/settings": () => ({ status: 404, rawText: "Not Found" }),
    });
    const p = provider();
    await p.login();
    const rewrites = await p.getRewrites();
    expect(rewrites.enabled).toBe(false);
  });

  test("access list maps the three lists", async () => {
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/access/list": () => ({
        status: 200,
        body: {
          allowed_clients: ["192.168.1.50"],
          disallowed_clients: ["192.168.1.99"],
          blocked_hosts: ["bad.example.com"],
        },
      }),
    });
    const p = provider();
    await p.login();
    const list = await p.getAccessList();
    expect(list.allowedClients).toEqual(["192.168.1.50"]);
    expect(list.disallowedClients).toEqual(["192.168.1.99"]);
    expect(list.blockedHosts).toEqual(["bad.example.com"]);
  });

  test("check_host sends name and optional client, mapping the verdict", async () => {
    let seenUrl = "";
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "GET /control/filtering/check_host": (url) => {
        seenUrl = url.toString();
        return {
          status: 200,
          body: { reason: "Filtered by rules", rules: [{ filter_list_id: 1, text: "||ads.example.com^" }], service_name: null, cname: null, ip_addrs: ["192.168.1.10"] },
        };
      },
    });
    const p = provider();
    await p.login();
    const result = await p.checkHost("ads.example.com", "192.168.1.50");
    const url = new URL(seenUrl);
    expect(url.searchParams.get("name")).toBe("ads.example.com");
    expect(url.searchParams.get("client")).toBe("192.168.1.50");
    expect(result.reason).toBe("Filtered by rules");
    expect(result.rules).toEqual([{ filterListId: 1, text: "||ads.example.com^" }]);
    expect(result.ipAddrs).toEqual(["192.168.1.10"]);
  });
});

// ---------------------------------------------------------------------------
// Write gating: every mutation requires the operator's explicit opt-in.
// ---------------------------------------------------------------------------

describe("AdGuard write gating", () => {
  test("without enableWriteControl every write is refused before any network call", async () => {
    mockFetch(loginRoutes()); // login itself would still work; writes must not fire
    const p = provider({ enableWriteControl: false });
    const writes: Array<() => Promise<unknown>> = [
      () => p.addFilterList("https://adaway.org/hosts.txt", "AdAway", false),
      () => p.setFilterList("https://adaway.org/hosts.txt", { name: "AdAway", enabled: true }, false),
      () => p.removeFilterList("https://adaway.org/hosts.txt", false),
      () => p.refreshFilterLists(),
      () => p.setUserRules(["||example.com^"]),
      () => p.addClient("device", ["192.168.1.50"]),
      () =>
        p.updateClient("device", {
          name: "device",
          ids: [],
          tags: [],
          filteringEnabled: true,
          useGlobalSettings: true,
          useGlobalBlockedServices: false,
          safebrowsingEnabled: false,
          parentalEnabled: false,
          ignoreQuerylog: false,
          ignoreStatistics: false,
          upstreams: [],
          upstreamsCacheEnabled: true,
          upstreamsCacheSize: 0,
          safeSearch: { enabled: false, bing: false, duckduckgo: false, ecosia: false, google: false, pixabay: false, yandex: false, youtube: false },
          blockedServices: [],
          blockedServicesTimeZone: "UTC",
        }),
      () => p.removeClient("device"),
      () => p.addRewrite("test.local", "192.168.1.10", true),
      () => p.deleteRewrite("test.local", "192.168.1.10"),
      () => p.setAccessList({ allowedClients: [], disallowedClients: [], blockedHosts: [] }),
    ];
    for (const write of writes) {
      const error = await write().catch((e) => e);
      expect(error).toBeInstanceOf(DnsError);
      expect((error as DnsError).code).toBe("unsupported_operation");
      expect((error as DnsError).message).toContain("write control is not enabled");
    }
    expect(calls.length).toBe(0); // not a single request left the process
  });
});

// ---------------------------------------------------------------------------
// Write wire shapes (with the opt-in on) — verified against v1.0.2.
// ---------------------------------------------------------------------------

function emptyClient(overrides?: Partial<import("../src/shared/types").DnsClientInfo>): import("../src/shared/types").DnsClientInfo {
  return {
    name: "device",
    ids: [],
    tags: [],
    filteringEnabled: true,
    useGlobalSettings: true,
    useGlobalBlockedServices: false,
    safebrowsingEnabled: false,
    parentalEnabled: false,
    ignoreQuerylog: false,
    ignoreStatistics: false,
    upstreams: [],
    upstreamsCacheEnabled: true,
    upstreamsCacheSize: 0,
    safeSearch: { enabled: false, bing: false, duckduckgo: false, ecosia: false, google: false, pixabay: false, yandex: false, youtube: false },
    blockedServices: [],
    blockedServicesTimeZone: "UTC",
    ...overrides,
  };
}

describe("AdGuard write wire shapes", () => {
  function withLogin(route: string, handler?: MockHandler): Record<string, MockHandler> {
    return {
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      [route]: handler ?? (() => ({ status: 200, body: {}, rawText: "OK" })),
    };
  }

  test("addFilterList posts url/name/whitelist", async () => {
    let body = "";
    mockFetch(withLogin("POST /control/filtering/add_url", (_url, init) => {
      body = String(init?.body);
      return { status: 200, rawText: "OK" };
    }));
    const p = provider();
    await p.login();
    await p.addFilterList("https://adaway.org/hosts.txt", "AdAway", false);
    expect(JSON.parse(body)).toEqual({ url: "https://adaway.org/hosts.txt", name: "AdAway", whitelist: false });
  });

  test("addFilterList omits a null name", async () => {
    let body = "";
    mockFetch(withLogin("POST /control/filtering/add_url", (_url, init) => {
      body = String(init?.body);
      return { status: 200, rawText: "OK" };
    }));
    const p = provider();
    await p.login();
    await p.addFilterList("https://example.com/hosts.txt", null, true);
    expect(JSON.parse(body)).toEqual({ url: "https://example.com/hosts.txt", whitelist: true });
  });

  test("setFilterList wraps the record in `data` and defaults name to the url", async () => {
    let body = "";
    mockFetch(withLogin("POST /control/filtering/set_url", (_url, init) => {
      body = String(init?.body);
      return { status: 200, rawText: "OK" };
    }));
    const p = provider();
    await p.login();
    await p.setFilterList("https://adaway.org/hosts.txt", { name: null, enabled: false }, false);
    expect(JSON.parse(body)).toEqual({
      url: "https://adaway.org/hosts.txt",
      whitelist: false,
      data: { url: "https://adaway.org/hosts.txt", name: "https://adaway.org/hosts.txt", enabled: false },
    });
  });

  test("refreshFilterLists returns the updated count from {updated: N}", async () => {
    mockFetch(withLogin("POST /control/filtering/refresh", () => ({ status: 200, body: { updated: 3 } })));
    const p = provider();
    await p.login();
    expect(await p.refreshFilterLists()).toBe(3);
  });

  test("setUserRules replaces the full rule set in one call", async () => {
    let body = "";
    mockFetch(withLogin("POST /control/filtering/set_rules", (_url, init) => {
      body = String(init?.body);
      return { status: 200, rawText: "OK 2 rules" };
    }));
    const p = provider();
    await p.login();
    await p.setUserRules(["||a.example^", "||b.example^"]);
    expect(JSON.parse(body)).toEqual({ rules: ["||a.example^", "||b.example^"] });
  });

  test("updateClient sends the wrapped {name: original, data: {...}} shape", async () => {
    const bodies: string[] = [];
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "POST /control/clients/update": (_url, init) => {
        bodies.push(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
    });
    const p = provider();
    await p.login();
    await p.updateClient("old-name", emptyClient({ name: "new-name", ids: ["192.168.1.50"], blockedServices: ["Doubleclick"] }));
    const parsed = JSON.parse(bodies[0]!);
    expect(parsed.name).toBe("old-name"); // the wrapper key identifies the record to replace
    expect(parsed.data.name).toBe("new-name");
    expect(parsed.data.ids).toEqual(["192.168.1.50"]);
    expect(parsed.data.filtering_enabled).toBe(true);
    expect(parsed.data.use_global_settings).toBe(true);
    expect(parsed.data.blocked_services).toEqual(["Doubleclick"]);

    // An empty service list serialises as null, exactly how the instance stores it.
    await p.updateClient("solo", emptyClient());
    expect(JSON.parse(bodies[1]!).data.blocked_services).toBe(null);
  });

  test("addClient and removeClient post the plain shapes", async () => {
    const bodies: string[] = [];
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "POST /control/clients/add": (_url, init) => {
        bodies.push(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
      "POST /control/clients/delete": (_url, init) => {
        bodies.push(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
    });
    const p = provider();
    await p.login();
    await p.addClient("homelan-host-key", ["192.168.1.50"]);
    await p.removeClient("homelan-host-key");
    expect(JSON.parse(bodies[0]!)).toEqual({
      name: "homelan-host-key", ids: ["192.168.1.50"],
      use_global_settings: true, filtering_enabled: true, use_global_blocked_services: true,
    });
    expect(JSON.parse(bodies[1]!)).toEqual({ name: "homelan-host-key" });
  });

  test("rewrite add/delete and access/set map camelCase onto the wire keys", async () => {
    const bodies: Record<string, unknown> = {};
    mockFetch({
      "POST /control/login": () => ({ status: 200, body: {}, headers: { "Set-Cookie": "agh_session=s; HttpOnly" } }),
      "POST /control/rewrite/add": (_url, init) => {
        bodies["add"] = JSON.parse(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
      "POST /control/rewrite/delete": (_url, init) => {
        bodies["delete"] = JSON.parse(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
      "POST /control/access/set": (_url, init) => {
        bodies["access"] = JSON.parse(String(init?.body));
        return { status: 200, rawText: "OK" };
      },
    });
    const p = provider();
    await p.login();
    await p.addRewrite("test-homelan.local", "192.168.1.10", true);
    await p.deleteRewrite("test-homelan.local", "192.168.1.10");
    await p.setAccessList({ allowedClients: ["192.168.1.50"], disallowedClients: [], blockedHosts: ["bad.example.com"] });
    expect(bodies["add"]).toEqual({ domain: "test-homelan.local", answer: "192.168.1.10", enabled: true });
    expect(bodies["delete"]).toEqual({ domain: "test-homelan.local", answer: "192.168.1.10" });
    expect(bodies["access"]).toEqual({
      allowed_clients: ["192.168.1.50"],
      disallowed_clients: [],
      blocked_hosts: ["bad.example.com"],
    });
  });
});

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

describe("DNS provider registry", () => {
  test("only AdGuard is supported for now, and null config yields no provider", () => {
    expect(createDnsProvider(null)).toBeNull();
    const ids = SUPPORTED_DNS_PROVIDERS.map((d) => d.id);
    expect(ids).toContain("adguard");
  });

  test("createDnsProvider builds the AdGuard provider from config", () => {
    const p = createDnsProvider({ provider: "adguard", baseUrl: "http://dns.test:3000/", username: "admin", password: "s", enableWriteControl: true });
    expect(p).toBeInstanceOf(AdGuardHomeProvider);
    expect(p?.id).toBe("adguard");
  });
});

// ---------------------------------------------------------------------------
// DnsManager: persistence, status, connect, capability-gated access
// ---------------------------------------------------------------------------

const dirs: string[] = [];

function makeManager(): { manager: DnsManager; path: string } {
  const dir = mkdtempSync(join(tmpdir(), "hl-dns-"));
  dirs.push(dir);
  const path = join(dir, "dns.json");
  return { manager: new DnsManager(path), path };
}

afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe("DnsManager persistence", () => {
  test("saveConfig writes 0600 and a fresh manager reloads the configuration", () => {
    const { manager, path } = makeManager();
    expect(manager.configured).toBe(false);
    expect(manager.safeConfig()).toBeNull();

    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s3cret", enableWriteControl: false });
    expect(existsSync(path)).toBe(true);
    expect(statSync(path).mode & 0o777).toBe(0o600); // credentials must not be world-readable

    const stored = JSON.parse(readFileSync(path, "utf8"));
    expect(stored.provider).toBe("adguard");
    expect(stored.password).toBe("s3cret");

    const reloaded = new DnsManager(path);
    expect(reloaded.configured).toBe(true);
    const safe = reloaded.safeConfig();
    expect(safe).toMatchObject({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", enableWriteControl: false, hasPassword: true });
    // The safe view never carries the secret itself.
    expect(JSON.stringify(safe)).not.toContain("s3cret");
  });

  test("a later save without a password keeps the previously stored one", () => {
    const { manager, path } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s3cret" });
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin" }); // no password given
    const stored = JSON.parse(readFileSync(path, "utf8"));
    expect(stored.password).toBe("s3cret");
  });

  test("HOMELAN_DNS_PASSWORD can supply a password the file never stored", () => {
    const { manager, path } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", enableWriteControl: false });
    expect(manager.safeConfig()?.hasPassword).toBe(false);

    process.env["HOMELAN_DNS_PASSWORD"] = "env-secret";
    try {
      const reloaded = new DnsManager(path);
      expect(reloaded.configured).toBe(true);
      expect(reloaded.safeConfig()?.hasPassword).toBe(true);
      // The env override lives in memory only — the file is never rewritten.
      expect(JSON.parse(readFileSync(path, "utf8")).password).toBeUndefined();
    } finally {
      delete process.env["HOMELAN_DNS_PASSWORD"];
    }
  });

  test("clearConfig removes the file so a restart stays unconfigured", () => {
    const { manager, path } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s3cret" });
    manager.clearConfig();
    expect(manager.configured).toBe(false);
    expect(existsSync(path)).toBe(false);
    expect(new DnsManager(path).configured).toBe(false);
  });

  test("clearConfig on an unconfigured manager is a no-op", () => {
    const { manager, path } = makeManager();
    manager.clearConfig(); // no file on disk; must not throw
    expect(manager.configured).toBe(false);
  });
});

describe("DnsManager connect and status", () => {
  test("connect without a provider fails explicitly (never simulated)", async () => {
    const { manager } = makeManager();
    const error = await manager.connect().catch((e) => e);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).name).toBe("NoDns");
  });

  test("testConnection reports an unreachable instance honestly", async () => {
    const { manager } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s" });
    globalThis.fetch = (async () => {
      throw new Error("ECONNREFUSED");
    }) as unknown as typeof fetch;
    const result = await manager.testConnection();
    expect(result.ok).toBe(false);
    expect(result.status.connected).toBe(false);
    expect(result.status.message).toContain("dns.test");
  });

  test("a successful connect records capabilities and server status", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hl-dns-"));
    dirs.push(dir);
    const path = join(dir, "dns.json");
    const statuses: Array<{ connected: boolean }> = [];
    const manager = new DnsManager(path, (status) => statuses.push(status));
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s" });

    mockFetch({
      ...allPresentRoutes(),
      "GET /control/status": () => ({ status: 200, body: { version: "v0.107.46", protection_enabled: true, running: true } }),
    });
    const caps = await manager.connect();
    expect(caps.queryLog).toBe(true);
    const status = manager.status();
    expect(status.connected).toBe(true);
    expect(status.reachable).toBe(true);
    expect(status.server?.version).toBe("v0.107.46");
    expect(status.message).toBeNull();
    // Every state transition (save → connect) pushed a status snapshot.
    expect(statuses.length).toBeGreaterThanOrEqual(2);
    expect(statuses.at(-1)!.connected).toBe(true);
  });
});

describe("DnsManager capability gating", () => {
  test("reads on an absent capability throw unsupported_operation", async () => {
    const { manager } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s" });
    const routes = allPresentRoutes();
    routes["GET /control/querylog"] = () => ({ status: 404, rawText: "Not Found" });
    mockFetch({ ...routes, "GET /control/status": () => ({ status: 200, body: { version: "v", running: true } }) });

    const error = await manager.getQueryLog({}).catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("unsupported_operation");
    expect((error as DnsError).message).toContain("queryLog");
  });

  test("writes pass the capability gate but stop at the write-control opt-in", async () => {
    const { manager } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s", enableWriteControl: false });
    mockFetch({ ...allPresentRoutes(), "GET /control/status": () => ({ status: 200, body: { version: "v", running: true } }) });

    const error = await manager.addRewrite("test.local", "192.168.1.10", true).catch((e) => e);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).code).toBe("unsupported_operation");
    expect((error as DnsError).message).toContain("write control is not enabled");
  });

  test("gated reads work end-to-end once connected", async () => {
    const { manager } = makeManager();
    manager.saveConfig({ provider: "adguard", baseUrl: "http://dns.test:3000", username: "admin", password: "s" });
    mockFetch({
      ...allPresentRoutes({ "GET /control/querylog": () => ({ status: 200, body: { data: [{ time: "2026-12-12T10:00:00Z", client: "192.168.1.50", question: { name: "example.com", type: "A", class: "INTERNET" }, status: "answered", reason: "None" }] } }) }),
      "GET /control/status": () => ({ status: 200, body: { version: "v", running: true } }),
    });
    const entries = await manager.getQueryLog({ limit: 10 });
    expect(entries.length).toBe(1);
    expect(entries[0]!.question.name).toBe("example.com");
  });
});
