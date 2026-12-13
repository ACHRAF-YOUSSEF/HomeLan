import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { DeviceRepo, DnsProviderRepo, DnsQueryRepo } from "../src/db/repos";
import type { DnsQueryInsert } from "../src/db/repos";
import { DnsQueryLogIngest, isBlockingReason } from "../src/services/dns-query-log";
import type { DnsQueryLogIngestOptions, DnsQueryLogSource } from "../src/services/dns-query-log";
import type { SafeDnsConfig } from "../src/services/dns-manager";
import { DnsError } from "../src/dns-integrations/types";
import type { DnsQueryLogOptions } from "../src/dns-integrations/types";
import type { DeviceRecord, DnsQueryEntry, DnsStatus } from "../src/shared/types";

/**
 * Ingestion-loop tests (commit P). The source is a fake that mimics the
 * provider's paging contract (newest-first, `limit`, strictly-older
 * `older_than`), so the loop logic — dedupe, catch-up, bounded backfill,
 * retention, honest failure — is tested without a live instance.
 */

const BASE_MS = Date.parse("2026-12-13T10:00:00.000Z");
function iso(ms: number): string {
    return new Date(ms).toISOString();
}

function makeEntry(time: string, overrides: Partial<DnsQueryEntry> = {}): DnsQueryEntry {
    return {
        time,
        client: "10.0.0.5",
        clientName: null,
        proto: "udp",
        question: { name: "example.com", type: "A", class: "IN" },
        status: "OK",
        reason: "Unfiltered",
        answers: ["93.184.216.34"],
        cached: false,
        elapsedMs: 5,
        upstream: "https://dns.quad9.net:5053",
        rules: [],
        answerDnssec: null,
        ...overrides,
    };
}

function makeDevice(ip: string): DeviceRecord {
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
    };
}

class FakeSource implements DnsQueryLogSource {
    log: DnsQueryEntry[] = [];
    pages: Array<{ limit: number | undefined; olderThan: string | null }> = [];
    failWith: Error | null = null;
    private configuredFlag: boolean;

    readonly config: SafeDnsConfig = {
        provider: "adguard",
        baseUrl: "http://10.0.0.1:3000",
        username: "admin",
        enableWriteControl: false,
        hasPassword: true,
    };

    constructor(init: { configured?: boolean; entries?: DnsQueryEntry[] } = {}) {
        this.configuredFlag = init.configured ?? true;
        this.log = init.entries ?? [];
    }

    get configured(): boolean {
        return this.configuredFlag;
    }

    safeConfig(): SafeDnsConfig | null {
        return this.config;
    }

    status(): DnsStatus {
        return {
            configured: this.configuredFlag,
            providerId: "adguard",
            connected: true,
            reachable: true,
            capabilities: null,
            message: null,
            lastCheckedAt: null,
            server: null,
            config: this.config,
        };
    }

    /** Mirrors the provider contract: newest-first, limit, strictly-older cursor. */
    async getQueryLog(options: DnsQueryLogOptions): Promise<DnsQueryEntry[]> {
        this.pages.push({ limit: options.limit, olderThan: options.olderThan ?? null });
        if (this.failWith) throw this.failWith;
        const sorted = [...this.log].sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0));
        const filtered = options.olderThan ? sorted.filter((e) => e.time < options.olderThan!) : sorted;
        return filtered.slice(0, options.limit ?? 20);
    }
}

function makeIngest(source: DnsQueryLogSource, options: DnsQueryLogIngestOptions = {}) {
    const db = openDatabase(":memory:");
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const ingest = new DnsQueryLogIngest(
        source,
        { queries: new DnsQueryRepo(db), providers: new DnsProviderRepo(db), devices: new DeviceRepo(db) },
        options,
    );
    return { db, ingest };
}

// ---------------------------------------------------------------------------

describe("isBlockingReason (commit P)", () => {
    test("Filtered* reasons and Denied are blocks; everything else is not", () => {
        for (const reason of ["FilteredBlackList", "FilteredBlockedService", "FilteredSafeBrowsing", "FilteredParental", "FilteredSafeSearch", "FilteredBannedResponse", "FilteredRateLimited", "Denied"]) {
            expect(isBlockingReason(reason)).toBe(true);
        }
        for (const reason of ["Unfiltered", "Rewrite", "RewrittenValid", "RewrittenInvalid", "NotFilteredNotFound", "UpstreamTimeout", "UpstreamInvalid", "ProcessingFailed", "Default", "External", "Local", "Cached", "SomethingNew"]) {
            expect(isBlockingReason(reason)).toBe(false);
        }
    });
});

describe("DnsQueryLogIngest (commit P)", () => {
    test("first run ingests the newest page and records the provider registry row", async () => {
        const source = new FakeSource({
            entries: [
                makeEntry(iso(BASE_MS), { question: { name: "a.com", type: "A", class: "IN" } }),
                makeEntry(iso(BASE_MS + 1000), { reason: "FilteredBlackList", status: "NOERROR", answers: ["0.0.0.0"], question: { name: "b.com", type: "A", class: "IN" } }),
                makeEntry(iso(BASE_MS + 2000), { reason: "Rewrite", answers: ["10.0.0.1"], question: { name: "c.com", type: "A", class: "IN" } }),
            ],
        });
        const { db, ingest } = makeIngest(source);

        const report = await ingest.runOnce();
        expect(report.ok).toBe(true);
        expect(report.fetched).toBe(3);
        expect(report.inserted).toBe(3);
        expect(report.pruned).toBe(0);
        expect(report.error).toBeNull();

        const queries = new DnsQueryRepo(db);
        const rows = queries.list({ limit: 10 });
        expect(rows.map((r) => r.domain)).toEqual(["c.com", "b.com", "a.com"]); // newest first
        const blockedRow = rows.find((r) => r.domain === "b.com")!;
        expect(blockedRow.blocked).toBe(true); // FilteredBlackList
        expect(blockedRow.reason).toBe("FilteredBlackList"); // verbatim
        expect(blockedRow.answers).toEqual(["0.0.0.0"]);
        expect(rows.find((r) => r.domain === "a.com")!.blocked).toBe(false);
        expect(rows.every((r) => r.provider === "adguard" && r.clientDeviceId === null)).toBe(true);

        // Registry row: the instance was reached, so it is recorded with the
        // last-known status snapshot.
        const provider = new DnsProviderRepo(db).findByKindAndBaseUrl("adguard", "http://10.0.0.1:3000")!;
        expect(provider.status_json).toBe(JSON.stringify(source.status()));
        expect(provider.last_checked_at).not.toBeNull();

        // Small log → tail reached on the first page → no pending backfill.
        expect(ingest.status().highWater).toBe(iso(BASE_MS + 2000));
        expect(ingest.status().backfillFrom).toBeNull();
    });

    test("re-running with no new entries is a no-op (dedupe, not duplication)", async () => {
        const entries = [makeEntry(iso(BASE_MS)), makeEntry(iso(BASE_MS + 1000))];
        const source = new FakeSource({ entries });
        const { db, ingest } = makeIngest(source);

        await ingest.runOnce();
        const second = await ingest.runOnce();
        expect(second.ok).toBe(true);
        expect(second.fetched).toBe(2); // the page is re-read...
        expect(second.inserted).toBe(0); // ...but nothing new lands
        expect(new DnsQueryRepo(db).count()).toBe(2);
    });

    test("entries that arrive between runs are picked up; the watermark advances", async () => {
        const source = new FakeSource({ entries: [makeEntry(iso(BASE_MS))] });
        const { db, ingest } = makeIngest(source);
        await ingest.runOnce();

        source.log.push(makeEntry(iso(BASE_MS + 5000), { question: { name: "late.com", type: "AAAA", class: "IN" } }));
        const report = await ingest.runOnce();
        expect(report.inserted).toBe(1);
        expect(ingest.status().highWater).toBe(iso(BASE_MS + 5000));
        expect(new DnsQueryRepo(db).list({ limit: 10 })[0].domain).toBe("late.com");
    });

    test("a log larger than one page is caught up within the tick budget", async () => {
        // 1200 entries: pages of 500 + 500 + 200 (partial tail) in one tick.
        const entries = Array.from({ length: 1200 }, (_, i) => makeEntry(iso(BASE_MS + i * 1000), { question: { name: `q${i}.com`, type: "A", class: "IN" } }));
        const source = new FakeSource({ entries });
        const { db, ingest } = makeIngest(source);

        const report = await ingest.runOnce();
        expect(report.inserted).toBe(1200);
        expect(source.pages.length).toBe(3);
        expect(ingest.status().backfillFrom).toBeNull(); // tail reached, nothing pending
        expect(new DnsQueryRepo(db).count()).toBe(1200);

        const again = await ingest.runOnce();
        expect(again.inserted).toBe(0); // dedupe absorbs the re-read
    });

    test("a backlog beyond the page budget drains one page per tick (backfill cursor)", async () => {
        // 2500 entries > 4 full pages (2000): phase 1 hits the cap, phase 2
        // takes one page in the same tick, and the remainder drains later —
        // nothing below the first tick's pages may be skipped forever.
        const entries = Array.from({ length: 2500 }, (_, i) => makeEntry(iso(BASE_MS + i * 1000), { question: { name: `q${i}.com`, type: "A", class: "IN" } }));
        const source = new FakeSource({ entries });
        const { db, ingest } = makeIngest(source);

        const first = await ingest.runOnce();
        expect(first.inserted).toBe(2500); // 4 catch-up pages + 1 backfill page
        expect(ingest.status().backfillFrom).not.toBeNull(); // boundary page was full: pending

        const second = await ingest.runOnce();
        expect(second.inserted).toBe(0); // the final (empty) page clears the cursor
        expect(ingest.status().backfillFrom).toBeNull();

        expect(new DnsQueryRepo(db).count()).toBe(2500);
        expect(ingest.status().insertedTotal).toBe(2500);
    });

    test("client IPs are linked to device UUIDs at ingest time (snapshot)", async () => {
        const source = new FakeSource({
            entries: [
                makeEntry(iso(BASE_MS), { client: "10.0.0.5" }),
                makeEntry(iso(BASE_MS + 1000), { client: "10.0.0.99" }), // never seen by discovery
            ],
        });
        const { db, ingest } = makeIngest(source);
        const devices = new DeviceRepo(db);
        devices.insert(makeDevice("10.0.0.5"));

        await ingest.runOnce();
        const rows = new DnsQueryRepo(db).list({ limit: 10 });
        const known = rows.find((r) => r.clientIp === "10.0.0.5")!;
        const unknown = rows.find((r) => r.clientIp === "10.0.0.99")!;
        expect(known.clientDeviceId).toBe(devices.idForIp("10.0.0.5") ?? null);
        expect(unknown.clientDeviceId).toBeNull(); // honest: no device, no link
    });

    test("retention prunes mirror rows older than the window, every tick", async () => {
        const old = iso(Date.now() - 45 * 86_400_000);
        const fresh = iso(Date.now());
        const source = new FakeSource({ entries: [makeEntry(old), makeEntry(fresh)] });
        const { db, ingest } = makeIngest(source, { retentionDays: 30 });

        const report = await ingest.runOnce();
        expect(report.inserted).toBe(2); // both land first...
        expect(report.pruned).toBe(1); // ...then the old one is pruned in the same tick
        const rows = new DnsQueryRepo(db).list({ limit: 10 });
        expect(rows).toHaveLength(1);
        expect(rows[0].at).toBe(fresh);
    });

    test("provider failures are honest and the next tick retries", async () => {
        const source = new FakeSource({ entries: [makeEntry(iso(BASE_MS))] });
        const { db, ingest } = makeIngest(source);

        source.failWith = new DnsError("unreachable", "connection refused");
        const failed = await ingest.runOnce();
        expect(failed.ok).toBe(false);
        expect(failed.inserted).toBe(0);
        expect(failed.error).toBe("connection refused");
        expect(ingest.status().lastError).toBe("connection refused");
        expect(new DnsQueryRepo(db).count()).toBe(0);
        // No registry row for an instance that was never reached.
        expect(new DnsProviderRepo(db).list()).toHaveLength(0);

        source.failWith = null;
        const recovered = await ingest.runOnce();
        expect(recovered.ok).toBe(true);
        expect(recovered.inserted).toBe(1);
        expect(ingest.status().lastError).toBeNull();
        expect(new DnsQueryRepo(db).count()).toBe(1);
    });

    test("an unconfigured instance is a no-op, never an error", async () => {
        const source = new FakeSource({ configured: false, entries: [makeEntry(iso(BASE_MS))] });
        const { db, ingest } = makeIngest(source);

        const report = await ingest.runOnce();
        expect(report).toEqual({ ok: true, fetched: 0, inserted: 0, pruned: 0, error: null });
        expect(new DnsQueryRepo(db).count()).toBe(0);
        expect(new DnsProviderRepo(db).list()).toHaveLength(0);
        expect(source.pages).toHaveLength(0); // not even a request was made
    });

    test("start/stop manages the loop; stop() is final", async () => {
        const source = new FakeSource({ entries: [makeEntry(iso(BASE_MS))] });
        const { ingest } = makeIngest(source, { pollIntervalMs: 5 });

        ingest.start();
        ingest.start(); // idempotent
        expect(ingest.status().running).toBe(true);
        await ingest.runOnce(); // one direct tick so the timer has work to do
        ingest.stop();
        expect(ingest.status().running).toBe(false);
        ingest.start(); // a stopped instance stays stopped
        expect(ingest.status().running).toBe(false);
    });
});
// ---------------------------------------------------------------------------
// Client coverage (commit S, audit §16.6)
// ---------------------------------------------------------------------------

function makeInsert(overrides: Partial<DnsQueryInsert> = {}): DnsQueryInsert {
    return {
        provider: "adguard",
        clientIp: "10.0.0.5",
        clientName: "laptop",
        clientDeviceId: null,
        domain: "example.com",
        qtype: "A",
        qclass: "IN",
        responseStatus: "OK",
        reason: "Unfiltered",
        blocked: false,
        answers: ["93.184.216.34"],
        cached: false,
        elapsedMs: 5,
        upstream: null,
        rules: [],
        answerDnssec: null,
        proto: "udp",
        at: iso(BASE_MS),
        ...overrides,
    };
}

function coverageRepo(): { db: ReturnType<typeof openDatabase>; repo: DnsQueryRepo } {
    const db = openDatabase(":memory:");
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    return { db, repo: new DnsQueryRepo(db) };
}

/**
 * `client_device_id` carries a real FK to devices(id), so coverage fixtures
 * seed the device rows first. `DeviceRepo.insert` generates its own UUID,
 * which tests cannot predict — a minimal raw insert keeps the ids stable.
 */
function seedDevice(db: ReturnType<typeof openDatabase>, id: string, ip: string): void {
    db.query("INSERT INTO devices (id, ip) VALUES (?, ?)").run(id, ip);
}

describe("DnsQueryRepo.coverage (commit S)", () => {
    test("empty mirror is an empty list — coverage never invents clients", () => {
        const { repo } = coverageRepo();
        expect(repo.coverage({ sinceIso: iso(BASE_MS), limit: 500 })).toEqual([]);
    });

    test("aggregates counts, blocks, and window boundaries per client", () => {
        const { db, repo } = coverageRepo();
        seedDevice(db, "dev-a", "10.0.0.5");
        const beforeWindow = iso(BASE_MS - 3_600_000);
        repo.insertMany([
            makeInsert({ clientIp: "10.0.0.5", clientDeviceId: "dev-a", clientName: "laptop", domain: "a.example", at: iso(BASE_MS + 60_000) }),
            makeInsert({ clientIp: "10.0.0.5", clientDeviceId: "dev-a", clientName: "laptop", domain: "b.example", blocked: true, reason: "FilteredBlackList", at: iso(BASE_MS + 120_000) }),
            makeInsert({ clientIp: "10.0.0.5", clientDeviceId: "dev-a", clientName: "laptop", domain: "c.example", at: beforeWindow }),
            makeInsert({ clientIp: "10.0.0.9", clientDeviceId: null, clientName: null, domain: "d.example", blocked: true, reason: "Denied", proto: "tcp", qtype: "AAAA", at: iso(BASE_MS + 30_000) }),
        ]);

        // Highest volume first; the pre-window row is excluded entirely.
        expect(repo.coverage({ sinceIso: iso(BASE_MS), limit: 500 })).toEqual([
            { clientIp: "10.0.0.5", clientName: "laptop", clientDeviceId: "dev-a", queries: 2, blocked: 1, firstAt: iso(BASE_MS + 60_000), lastAt: iso(BASE_MS + 120_000) },
            { clientIp: "10.0.0.9", clientName: null, clientDeviceId: null, queries: 1, blocked: 1, firstAt: iso(BASE_MS + 30_000), lastAt: iso(BASE_MS + 30_000) },
        ]);
    });

    test("DHCP churn reports as separate rows, never a guessed merge", () => {
        const { db, repo } = coverageRepo();
        // The FK only requires the ids to exist; devices.ip is unique, so the
        // two snapshots of the same client sit on placeholder ips.
        seedDevice(db, "dev-old", "10.0.0.5");
        seedDevice(db, "dev-new", "10.0.0.6");
        repo.insertMany([
            makeInsert({ clientIp: "10.0.0.5", clientDeviceId: "dev-old", domain: "a.example", at: iso(BASE_MS) }),
            makeInsert({ clientIp: "10.0.0.5", clientDeviceId: "dev-new", domain: "b.example", at: iso(BASE_MS + 60_000) }),
        ]);

        const coverage = repo.coverage({ sinceIso: iso(BASE_MS), limit: 500 });
        expect(coverage).toHaveLength(2);
        expect(coverage.map((entry) => entry.clientDeviceId).sort()).toEqual(["dev-new", "dev-old"]);
    });

    test("limit caps the rows and the busiest clients win", () => {
        const { db, repo } = coverageRepo();
        const rows: DnsQueryInsert[] = [];
        for (let i = 0; i < 5; i++) {
            seedDevice(db, `dev-${i}`, `10.0.1.${i}`);
            for (let j = 0; j <= i; j++) {
                rows.push(makeInsert({ clientIp: `10.0.1.${i}`, clientDeviceId: `dev-${i}`, domain: `d${j}.example`, at: iso(BASE_MS + j * 1000) }));
            }
        }
        repo.insertMany(rows);

        const coverage = repo.coverage({ sinceIso: iso(BASE_MS), limit: 2 });
        expect(coverage).toHaveLength(2);
        expect(coverage[0].clientIp).toBe("10.0.1.4"); // 5 queries
        expect(coverage[1].clientIp).toBe("10.0.1.3"); // 4 queries
    });
});
