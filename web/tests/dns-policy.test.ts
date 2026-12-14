import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import type { Database } from "bun:sqlite";
import { openDatabase } from "../src/db/index";
import { runMigrations } from "../src/db/migrations";
import { DeviceRepo, DnsProviderRepo, DnsSyncStateRepo, GroupRepo, PolicyRepo } from "../src/db/repos";
import type { DeviceRecord, DnsCheckResult, DnsClientInfo, DnsFilteringStatus, DnsSafeSearch } from "../src/shared/types";
import type { SafeDnsConfig } from "../src/services/dns-manager";
import { DnsPolicyEngine } from "../src/services/dns-policy";
import type { DnsPolicySource } from "../src/services/dns-policy";

const MIGRATIONS_DIR = join(import.meta.dir, "..", "src", "db", "migrations");

function freshDb(): Database {
  const db = openDatabase(":memory:");
  runMigrations(db, MIGRATIONS_DIR);
  return db;
}

function device(ip: string, overrides: Partial<DeviceRecord> = {}): DeviceRecord {
  return {
    ip,
    hostname: null,
    mac: null,
    vendor: null,
    name: null,
    category: "unknown",
    trusted: false,
    firstSeen: "2026-01-01T00:00:00.000Z",
    lastSeen: "2026-01-01T00:00:00.000Z",
    reachable: true,
    connectionStatus: "online",
    internetAccess: "unknown",
    blockReason: null,
    openPorts: null,
    lastScanSubnet: "10.0.0.0/24",
    ...overrides,
  };
}

function safeSearch(): DnsSafeSearch {
  return { enabled: false, bing: false, duckduckgo: false, ecosia: false, google: false, pixabay: false, yandex: false, youtube: false };
}

function makeClient(name: string, ids: string[]): DnsClientInfo {
  return {
    name,
    ids: [...ids],
    tags: [],
    filteringEnabled: true,
    useGlobalSettings: true,
    useGlobalBlockedServices: true,
    safebrowsingEnabled: false,
    parentalEnabled: false,
    ignoreQuerylog: false,
    ignoreStatistics: false,
    upstreams: [],
    upstreamsCacheEnabled: true,
    upstreamsCacheSize: 0,
    safeSearch: safeSearch(),
    blockedServices: [],
    blockedServicesTimeZone: "UTC",
  };
}

function notFiltered(): DnsCheckResult {
  return { reason: "NotFilteredInternet", rules: [], serviceName: null, cname: null, ipAddrs: null };
}

/** Subdomain-aware match, mirroring `||domain^` semantics. */
function matches(ruleDomain: string, host: string): boolean {
  return host === ruleDomain || host.endsWith(`.${ruleDomain}`);
}

/**
 * In-memory DNS instance for the reconciliation tests. Mimics the verified
 * contract: `$client`-scoped rules, `@@` exceptions winning regardless of
 * order, clients keyed by name with IP ids, and (optionally) rules that only
 * take effect after a few check_host calls — set_rules applies asynchronously
 * (verified live).
 */
class FakeDnsSource implements DnsPolicySource {
  configured = true;
  users: string[] = [];
  clients: DnsClientInfo[] = [];
  writeControl = true;
  baseUrl = "http://10.0.0.1:3000";

  ruleWrites: string[][] = [];
  clientOps: string[] = [];
  statusReads = 0;
  failStatus = false;
  failClients = false;
  /** While > 0, every check_host call returns "not yet effective". */
  staleChecks = 0;
  /** Domains check_host will never match (simulates an unenforced rule). */
  neverMatch = new Set<string>();

  safeConfig(): SafeDnsConfig | null {
    if (!this.configured) return null;
    return { provider: "adguard", baseUrl: this.baseUrl, username: "admin", enableWriteControl: this.writeControl, hasPassword: true };
  }

  async getFilteringStatus(): Promise<DnsFilteringStatus> {
    this.statusReads++;
    if (this.failStatus) throw new Error("connect ECONNREFUSED 10.0.0.1:3000");
    return { blocklists: [], allowlists: [], userRules: [...this.users], interval: 24, enabled: true };
  }

  async getClients(): Promise<DnsClientInfo[]> {
    if (this.failClients) throw new Error("connect ECONNREFUSED 10.0.0.1:3000");
    return this.clients.map((c) => ({ ...c, ids: [...c.ids] }));
  }

  async setUserRules(rules: string[]): Promise<void> {
    this.ruleWrites.push([...rules]);
    this.users = [...rules];
  }

  async addClient(name: string, ids: string[]): Promise<void> {
    if (this.clients.some((c) => c.ids.some((id) => ids.includes(id)))) throw new Error("duplicate client IP");
    this.clientOps.push(`add:${name}`);
    this.clients.push(makeClient(name, ids));
  }

  async updateClient(originalName: string, client: DnsClientInfo): Promise<void> {
    this.clientOps.push(`update:${originalName}->${client.ids.join(",")}`);
    const idx = this.clients.findIndex((c) => c.name === originalName);
    if (idx >= 0) this.clients[idx] = { ...client, ids: [...client.ids] };
  }

  async removeClient(name: string): Promise<void> {
    this.clientOps.push(`remove:${name}`);
    this.clients = this.clients.filter((c) => c.name !== name);
  }

  async checkHost(host: string, client?: string | null): Promise<DnsCheckResult> {
    if (this.staleChecks > 0) {
      this.staleChecks--;
      return notFiltered();
    }
    const clientName = this.clients.find((c) => c.ids.includes(client ?? ""))?.name ?? null;
    // Exceptions win regardless of rule order (verified live).
    for (const rule of this.users) {
      const m = /^@@\|\|([^/^]+)\^\$client='([^']+)'$/.exec(rule);
      if (m && clientName === m[2] && !this.neverMatch.has(m[1]) && matches(m[1], host)) {
        return { reason: "NotFilteredWhiteList", rules: [{ filterListId: 0, text: rule }], serviceName: null, cname: null, ipAddrs: null };
      }
    }
    for (const rule of this.users) {
      const m = /^\|\|([^/^]+)\^\$client='([^']+)'$/.exec(rule);
      if (m && clientName === m[2] && !this.neverMatch.has(m[1]) && matches(m[1], host)) {
        return { reason: "FilteredBlackList", rules: [{ filterListId: 0, text: rule }], serviceName: null, cname: null, ipAddrs: null };
      }
    }
    return notFiltered();
  }
}

interface Harness {
  db: Database;
  devices: DeviceRepo;
  groups: GroupRepo;
  policies: PolicyRepo;
  syncState: DnsSyncStateRepo;
  providers: DnsProviderRepo;
  source: FakeDnsSource;
  engine: DnsPolicyEngine;
}

function harness(): Harness {
  const db = freshDb();
  const devices = new DeviceRepo(db);
  const groups = new GroupRepo(db);
  const policies = new PolicyRepo(db);
  const syncState = new DnsSyncStateRepo(db);
  const providers = new DnsProviderRepo(db);
  const source = new FakeDnsSource();
  const engine = new DnsPolicyEngine(
    source,
    { policies, syncState, providers, devices, groups },
    { verifyRounds: 5, verifyDelayMs: 1 }, // no real waiting in tests
  );
  return { db, devices, groups, policies, syncState, providers, source, engine };
}
describe("DnsPolicyEngine — planning (preview)", () => {
  test("unions block domains across profiles, dedupes, sorts, and lets allow win across profiles", () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;

    h.policies.create(
      { kind: "dns_profile", name: "A", spec: { blockDomains: ["tracker.example.net", "ads.example.com"], allowDomains: ["safe.example.com"] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 1 }] },
      "t",
    );
    h.policies.create(
      { kind: "dns_profile", name: "B", spec: { blockDomains: ["ads.example.com", "blocked.example.com"], allowDomains: ["blocked.example.com"] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] },
      "t",
    );

    const preview = h.engine.preview();
    expect(preview).toHaveLength(1);
    const [entry] = preview;
    expect(entry.ip).toBe("10.0.0.5");
    expect(entry.deviceName).toBe("Lab PC");
    expect(entry.clientName).toBe("homelan-lab-pc");
    // ads.example.com deduped; blocked.example.com cancelled by profile B's allow.
    expect(entry.blockDomains).toEqual(["ads.example.com", "tracker.example.net"]);
    expect(entry.allowDomains).toEqual(["blocked.example.com", "safe.example.com"]);
  });

  test("assignments outside their validity window are inactive", () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    const now = Date.now();
    const iso = (ms: number) => new Date(ms).toISOString();

    h.policies.create(
      {
        kind: "dns_profile",
        name: "expired",
        spec: { blockDomains: ["old.example.com"], allowDomains: [] },
        createdBy: null,
        assignments: [{ targetType: "device", targetId: deviceId, priority: 0, validFrom: iso(now - 7_200_000), validUntil: iso(now - 3_600_000) }],
      },
      "t",
    );
    h.policies.create(
      {
        kind: "dns_profile",
        name: "future",
        spec: { blockDomains: ["later.example.com"], allowDomains: [] },
        createdBy: null,
        assignments: [{ targetType: "device", targetId: deviceId, priority: 0, validFrom: iso(now + 3_600_000) }],
      },
      "t",
    );
    h.policies.create(
      {
        kind: "dns_profile",
        name: "open",
        spec: { blockDomains: ["now.example.com"], allowDomains: [] },
        createdBy: null,
        assignments: [{ targetType: "device", targetId: deviceId, priority: 0, validFrom: iso(now - 3_600_000) }],
      },
      "t",
    );

    const preview = h.engine.preview();
    expect(preview).toHaveLength(1);
    expect(preview[0].blockDomains).toEqual(["now.example.com"]);
  });

  test("group assignments fan out to member devices; clients get deterministic scoped names", () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    h.devices.insert(device("10.0.0.6", { name: "Kids Tablet" }));
    const group = h.groups.createGroup("g-kids", "Kids");
    h.groups.addMember("g-kids", "10.0.0.6");

    h.policies.create(
      { kind: "dns_profile", name: "K", spec: { blockDomains: ["tiktok.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "group", targetId: group.id, priority: 0 }] },
      "t",
    );

    const preview = h.engine.preview();
    expect(preview.map((p) => p.ip)).toEqual(["10.0.0.6"]); // only the member is covered
    expect(preview[0].clientName).toBe("homelan-kids-tablet");
    expect(preview[0].blockDomains).toEqual(["tiktok.com"]);
  });
});

describe("DnsPolicyEngine — reconcile", () => {
  test("first run writes $client-scoped rules, registers the client, verifies, records synced", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create(
      {
        kind: "dns_profile",
        name: "Kids",
        spec: { blockDomains: ["ads.example.com"], allowDomains: ["safe.example.com"] },
        createdBy: null,
        assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }],
      },
      "t",
    );

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(report.ok).toBe(true);
    expect(report.changed).toBe(true);
    expect(report.rules).toBe(2);
    expect(report.devices).toBe(1);
    expect(report.verification).toEqual({ checked: 2, failures: [] });

    expect(h.source.users).toEqual(["||ads.example.com^$client='homelan-lab-pc'", "@@||safe.example.com^$client='homelan-lab-pc'"]);
    expect(h.source.ruleWrites).toHaveLength(1);
    expect(h.source.clients.map((c) => c.name)).toEqual(["homelan-lab-pc"]);
    expect(h.source.clients[0].ids).toEqual(["10.0.0.5"]);

    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    const state = h.syncState.get(providerId)!;
    expect(state.status).toBe("synced");
    expect(state.policyRevision).toBe(1);
    expect(state.error).toBeNull();
    expect(state.appliedRules).toEqual(h.source.users);
  });

  test("write control off reports skipped honestly and records status skipped", async () => {
    const h = harness();
    h.source.writeControl = false;
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [] }, "t");

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("skipped");
    expect(report.ok).toBe(false);
    expect(report.error).toMatch(/write control/i);
    expect(h.source.ruleWrites).toHaveLength(0);

    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    expect(h.syncState.get(providerId)!.status).toBe("skipped");
  });

  test("no DNS provider configured reports unconfigured and touches nothing", async () => {
    const h = harness();
    h.source.configured = false;

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("unconfigured");
    expect(report.ok).toBe(false);
    expect(h.source.statusReads).toBe(0);
    expect(h.source.ruleWrites).toHaveLength(0);
  });

  test("an already-synced instance at the current revision is confirmed as no_change", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    const first = await h.engine.reconcile();
    expect(first.outcome).toBe("synced");
    const writesAfterFirst = h.source.ruleWrites.length;

    const second = await h.engine.reconcile();
    expect(second.outcome).toBe("no_change");
    expect(second.ok).toBe(true);
    expect(h.source.ruleWrites).toHaveLength(writesAfterFirst); // nothing re-written
    expect(h.source.clientOps).toHaveLength(1); // the initial add only
  });
});

describe("DnsPolicyEngine — ownership guard", () => {
  test("foreign rules in the slot are never clobbered: refused, state untouched otherwise", async () => {
    const h = harness();
    h.source.users = ["||operator-rule.example.com^"]; // no $client scope — an operator's rule
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("refused");
    expect(report.ok).toBe(false);
    expect(report.error).toMatch(/foreign rule/);
    expect(h.source.users).toEqual(["||operator-rule.example.com^"]); // untouched
    expect(h.source.ruleWrites).toHaveLength(0);
    expect(h.source.clientOps).toHaveLength(0);

    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    const state = h.syncState.get(providerId)!;
    expect(state.status).toBe("failed");
    expect(state.error).toMatch(/foreign rule/);
    expect(state.appliedRules).toEqual([]); // nothing was ever applied by Homelan
  });

  test("an intact instance that already matches is confirmed without rewriting", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile(); // synced, appliedRules recorded
    const writesAfterFirst = h.source.ruleWrites.length;
    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    expect(h.syncState.get(providerId)!.status).toBe("synced");

    // The instance keeps its rules (a restart would too); state is intact →
    // the guard accepts them and the run confirms without rewriting.
    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("no_change");
    expect(report.changed).toBe(false);
    expect(h.source.ruleWrites).toHaveLength(writesAfterFirst);
  });

  test("losing the sync-state bookkeeping fails closed: the slot is treated as foreign", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile();
    const writesAfterFirst = h.source.ruleWrites.length;

    // Without the applied-rules record, ownership cannot be proven — even for
    // rules Homelan itself wrote. Fail closed: refuse, never clobber.
    h.db.query("DELETE FROM dns_sync_state").run();
    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("refused");
    expect(report.error).toMatch(/foreign rule/);
    expect(h.source.ruleWrites).toHaveLength(writesAfterFirst); // still nothing rewritten
  });
});

describe("DnsPolicyEngine — convergence", () => {
  test("a policy edit bumps the revision and the next run rewrites and re-verifies", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    const policy = h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile();
    expect(h.policies.currentRevision()).toBe(1);

    h.policies.update(policy.id, { spec: { blockDomains: ["ads.example.com", "new.example.com"], allowDomains: [] } }, "t");
    expect(h.policies.currentRevision()).toBe(2);

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(report.changed).toBe(true);
    expect(h.source.users).toContain("||new.example.com^$client='homelan-lab-pc'");

    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    expect(h.syncState.get(providerId)!.policyRevision).toBe(2);
  });

  test("verification polling tolerates set_rules applying asynchronously", async () => {
    const h = harness();
    h.source.staleChecks = 3; // the first three check_host calls see stale state
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(report.verification).toEqual({ checked: 1, failures: [] });
  });

  test("an unrelated unfiltered response cannot verify an allow rule", async () => {
    const h = harness();
    h.source.neverMatch.add("allowed.test");
    h.devices.insert(device("10.0.0.5"));
    const targetId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({
      kind: "dns_profile", name: "Allow", createdBy: null,
      spec: { blockDomains: [], allowDomains: ["allowed.test"] },
      assignments: [{ targetType: "device", targetId, priority: 0 }],
    }, "t");
    const result = await h.engine.reconcile();
    expect(result.ok).toBe(false);
    expect(result.verification?.failures[0]?.expected).toBe("allowed");
  });

  test("a failed verification records applied rules and the next run self-heals", async () => {
    const h = harness();
    h.source.neverMatch.add("ads.example.com"); // the rule is written but never enforced
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    const failed = await h.engine.reconcile();
    expect(failed.outcome).toBe("failed");
    expect(failed.changed).toBe(true); // the write DID land
    expect(failed.verification!.failures).toHaveLength(1);
    expect(failed.verification!.failures[0].expected).toBe("blocked");

    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    const state = h.syncState.get(providerId)!;
    expect(state.status).toBe("failed");
    // Rules recorded as applied → the ownership guard passes next tick and
    // the run converges without rewriting.
    expect(state.appliedRules).toEqual(h.source.users);

    const stillFailing = await h.engine.reconcile();
    expect(stillFailing.ok).toBe(false);
    expect(stillFailing.changed).toBe(false);
    expect(h.syncState.get(providerId)!.status).toBe("failed");
    h.source.neverMatch.clear(); // the instance starts enforcing
    const healed = await h.engine.reconcile();
    expect(healed.outcome).toBe("synced");
    expect(healed.changed).toBe(false); // rules already match; no rewrite needed
    expect(healed.verification).toEqual({ checked: 1, failures: [] });
    expect(h.syncState.get(providerId)!.status).toBe("synced");
  });

  test("a transport failure leaves the sync state untouched", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    const policy = h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile();
    const providerId = h.providers.findByKindAndBaseUrl("adguard", h.source.baseUrl)!.id;
    const before = h.syncState.get(providerId)!;
    expect(before.status).toBe("synced");

    h.policies.update(policy.id, { spec: { blockDomains: ["ads.example.com", "more.example.com"], allowDomains: [] } }, "t");
    h.source.failStatus = true;

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("failed");
    expect(report.error).toMatch(/could not read filtering status/);
    expect(h.source.ruleWrites).toHaveLength(1); // the failed run wrote nothing

    const after = h.syncState.get(providerId)!;
    expect(after.status).toBe("synced"); // state describes the last real outcome
    expect(after.policyRevision).toBe(1);
    expect(after.lastSyncAt).toBe(before.lastSyncAt);
  });
});

describe("DnsPolicyEngine — client lifecycle", () => {
  test("an IP change updates the client ids in place; operator clients are never touched", async () => {
    const h = harness();
    h.source.clients.push(makeClient("office-printer", ["10.0.0.99"])); // operator-created, no prefix
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile();
    expect(h.source.clients.map((c) => c.name).sort()).toEqual(["homelan-lab-pc", "office-printer"]);

    // DHCP moves the device; the row keeps its UUID identity.
    h.db.query("UPDATE devices SET ip = ? WHERE id = ?").run("10.0.0.55", deviceId);
    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(h.source.clientOps).toContain("update:homelan-lab-pc->10.0.0.55");
    expect(h.source.clientOps.filter((op) => op.startsWith("remove:"))).toHaveLength(0);
    expect(h.source.clients.find((c) => c.name === "homelan-lab-pc")!.ids).toEqual(["10.0.0.55"]);
    expect(h.source.clients.find((c) => c.name === "office-printer")).toBeDefined();
  });

  test("a renamed device updates its managed client in place and preserves the operator's client", async () => {
    const h = harness();
    h.source.clients.push(makeClient("printer", ["10.0.0.99"]));
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");

    await h.engine.reconcile();
    h.db.query("UPDATE devices SET name = ? WHERE id = ?").run("Work PC", deviceId);

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(h.source.clientOps).toEqual(["add:homelan-lab-pc", "update:homelan-lab-pc->10.0.0.5"]);
    expect(report.verification).toEqual({ checked: 1, failures: [] });
    expect(h.source.users).toEqual(["||ads.example.com^$client='homelan-work-pc'"]);
    expect(h.source.clients.map((c) => c.name).sort()).toEqual(["homelan-work-pc", "printer"]);
  });

  test("two devices sharing a name get deterministic distinct clients (no churn across runs)", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Phone" }));
    h.devices.insert(device("10.0.0.6", { name: "phone" })); // same slug after normalisation
    const idA = h.devices.idForIp("10.0.0.5")!;
    const idB = h.devices.idForIp("10.0.0.6")!;
    h.policies.create(
      {
        kind: "dns_profile",
        name: "K",
        spec: { blockDomains: ["ads.example.com"], allowDomains: [] },
        createdBy: null,
        assignments: [
          { targetType: "device", targetId: idA, priority: 0 },
          { targetType: "device", targetId: idB, priority: 0 },
        ],
      },
      "t",
    );

    const first = await h.engine.reconcile();
    expect(first.outcome).toBe("synced");
    const names = h.source.clients.map((c) => c.name).sort();
    expect(names).toHaveLength(2);
    expect(new Set(names).size).toBe(2);
    expect(names[0]).toBe("homelan-phone");
    expect(names[1].startsWith("homelan-phone-")).toBe(true); // id-suffixed fallback

    // A second run must not churn the client list (same names, no ops).
    h.policies.update(h.policies.list()[0].id, { spec: { blockDomains: ["ads.example.com", "x.example.com"], allowDomains: [] } }, "t");
    const second = await h.engine.reconcile();
    expect(second.outcome).toBe("synced");
    expect(h.source.clients.map((c) => c.name).sort()).toEqual(names);
    expect(h.source.clientOps.filter((op) => op.startsWith("add:") || op.startsWith("remove:"))).toHaveLength(2); // only the very first run
  });

  test("dangling assignment targets are reported, not guessed", async () => {
    const h = harness();
    h.devices.insert(device("10.0.0.5", { name: "Lab PC" }));
    const deviceId = h.devices.idForIp("10.0.0.5")!;
    h.policies.create({ kind: "dns_profile", name: "K", spec: { blockDomains: ["ads.example.com"], allowDomains: [] }, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "t");
    // The device row disappears before the next sync (deleted between runs).
    h.db.query("DELETE FROM devices WHERE id = ?").run(deviceId);

    const report = await h.engine.reconcile();
    expect(report.outcome).toBe("synced");
    expect(report.skippedTargets).toEqual([`device:${deviceId}`]);
    expect(h.source.ruleWrites).toHaveLength(0); // no device → no rules
    expect(h.source.clients).toHaveLength(0);
  });
});
