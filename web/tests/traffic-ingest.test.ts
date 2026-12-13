import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { CaptureSourceRepo, DeviceRepo, TrafficFlowRepo } from "../src/db/repos";
import type { TrafficFlowInsert } from "../src/db/repos";
import { FlowIngest } from "../src/services/flow-ingest";
import type { FlowIngestOptions, FlowIngestSource } from "../src/services/flow-ingest";
import type { EngineCaptureStatus, EngineFlow } from "../src/services/engine-client";
import type { DeviceRecord } from "../src/shared/types";

/**
 * Flow-mirror tests (commit U). The source is a fake that mimics the
 * engine's contract (capture status + flow aggregates), so the loop logic —
 * idle capture skips the fetch, upsert replacement, snapshot device links,
 * registry honesty, retention — is tested without a live engine or
 * CAP_NET_RAW. Nothing here is ever simulated beyond the fake's responses.
 */

const BASE_MS = Date.parse("2026-12-13T10:00:00.000Z");
function iso(ms: number): string {
    return new Date(ms).toISOString();
}

function makeFlow(overrides: Partial<EngineFlow> = {}): EngineFlow {
    return {
        src_ip: "192.168.1.50",
        dst_ip: "192.168.1.1",
        proto: "tcp",
        src_port: 52000,
        dst_port: 443,
        service: "https",
        bytes: 1500,
        packets: 10,
        first_at: iso(BASE_MS),
        last_at: iso(BASE_MS + 5000),
        direction: "out",
        capture_source: "datalink",
        ...overrides,
    };
}

function makeStatus(overrides: Partial<EngineCaptureStatus> = {}): EngineCaptureStatus {
    return {
        running: true,
        interface: "eth0",
        started_at: iso(BASE_MS - 60_000),
        frames_seen: 12_345,
        frames_dropped: 0,
        parse_errors: 2,
        flows: 3,
        flows_evicted: 0,
        max_flows: 4096,
        visibility_note: "datalink capture sees broadcast/multicast and this host's own unicast only",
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
        lastScanSubnet: "192.168.1.0/24",
    };
}

class FakeSource implements FlowIngestSource {
    status: EngineCaptureStatus = makeStatus();
    /** Field is `flowLog`, not `flows` — the method `flows()` must stay callable. */
    flowLog: EngineFlow[] = [];
    statusCalls = 0;
    flowCalls = 0;
    failWith: Error | null = null;

    constructor(init: { configured?: boolean } = {}) {
        this.configuredFlag = init.configured ?? true;
    }

    private configuredFlag: boolean;

    get configured(): boolean {
        return this.configuredFlag;
    }

    async captureStatus(): Promise<EngineCaptureStatus> {
        this.statusCalls++;
        if (this.failWith) throw this.failWith;
        return this.status;
    }

    async flows(limit: number): Promise<{ flows: EngineFlow[] }> {
        this.flowCalls++;
        if (this.failWith) throw this.failWith;
        return { flows: this.flowLog.slice(0, limit) };
    }
}

function makeIngest(source: FlowIngestSource, options: FlowIngestOptions = {}) {
    const db = openDatabase(":memory:");
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const devices = new DeviceRepo(db);
    const ingest = new FlowIngest(
        source,
        { flows: new TrafficFlowRepo(db), sources: new CaptureSourceRepo(db), devices },
        options,
    );
    return { db, devices, ingest };
}

function seedDevice(db: ReturnType<typeof openDatabase>, ip: string): void {
    // Minimal device row: idForIp only needs (id, ip); the honest-state
    // columns stay at their schema defaults (never_seen, untrusted).
    db.query("INSERT INTO devices (id, ip) VALUES (?, ?)").run(`dev-${ip}`, ip);
}

// ---------------------------------------------------------------------------

describe("TrafficFlowRepo (commit U)", () => {
    function makeRepo() {
        const db = openDatabase(":memory:");
        runMigrations(db, BUNDLED_MIGRATIONS_DIR);
        return { db, repo: new TrafficFlowRepo(db) };
    }

    function insert(overrides: Partial<TrafficFlowInsert> = {}): TrafficFlowInsert {
        return {
            srcIp: "192.168.1.50",
            dstIp: "192.168.1.1",
            srcDeviceId: null,
            dstDeviceId: null,
            srcPort: 52000,
            dstPort: 443,
            proto: "tcp",
            service: "https",
            bytes: 1500,
            packets: 10,
            firstAt: iso(BASE_MS),
            lastAt: iso(BASE_MS + 5000),
            captureSource: "datalink",
            direction: "out",
            ...overrides,
        };
    }

    test("upsert replaces the engine's session aggregates on re-ingest", () => {
        const { repo } = makeRepo();
        expect(repo.upsertMany([insert()])).toBe(1);
        // Same 5-tuple, bigger counters: the engine's newest numbers win.
        expect(repo.upsertMany([insert({ bytes: 9000, packets: 60, lastAt: iso(BASE_MS + 9000) })])).toBe(1);
        const rows = repo.list({ limit: 10 });
        expect(rows.length).toBe(1);
        expect(rows[0].bytes).toBe(9000);
        expect(rows[0].packets).toBe(60);
        expect(rows[0].lastAt).toBe(iso(BASE_MS + 9000));
    });

    test("portless flows dedupe through the generated key (NULL ports collide)", () => {
        const { repo } = makeRepo();
        repo.upsertMany([insert({ srcPort: null, dstPort: null, proto: "icmp" })]);
        repo.upsertMany([insert({ srcPort: null, dstPort: null, proto: "icmp", bytes: 200 })]);
        const rows = repo.list({ limit: 10 });
        expect(rows.length).toBe(1); // no ghost second row for the same ICMP flow
        expect(rows[0].srcPort).toBeNull(); // stored ports stay NULL — never invented
        expect(rows[0].bytes).toBe(200);
    });

    test("device links are ingest-time snapshots, never rewritten", () => {
        const { db, repo } = makeRepo();
        seedDevice(db, "192.168.1.50");
        repo.upsertMany([insert({ srcDeviceId: "dev-192.168.1.50" })]);
        // A later upsert resolves no device (row gone in the resolver's eyes):
        // the existing snapshot must survive, not be clobbered with NULL.
        repo.upsertMany([insert({ srcDeviceId: null, bytes: 2000 })]);
        const row = repo.list({ limit: 10 })[0];
        expect(row.srcDeviceId).toBe("dev-192.168.1.50");
        expect(row.bytes).toBe(2000);
    });

    test("list filters by src/dst IP, proto and device; newest window first", () => {
        const { db, repo } = makeRepo();
        db.query("INSERT INTO devices (id, ip) VALUES ('dev-x', '10.0.0.9')").run();
        repo.upsertMany([
            insert({ srcIp: "10.0.0.1", dstIp: "10.0.0.2", lastAt: iso(BASE_MS) }),
            insert({ srcIp: "10.0.0.1", dstIp: "10.0.0.3", proto: "udp", srcPort: 123, dstPort: 53, lastAt: iso(BASE_MS + 1000) }),
            insert({ srcIp: "10.0.0.9", dstIp: "10.0.0.2", srcDeviceId: "dev-x", lastAt: iso(BASE_MS + 2000) }),
        ]);
        const all = repo.list({ limit: 10 });
        expect(all.map((r) => r.lastAt)).toEqual([iso(BASE_MS + 2000), iso(BASE_MS + 1000), iso(BASE_MS)]);
        expect(repo.list({ limit: 10, srcIp: "10.0.0.1" }).length).toBe(2);
        expect(repo.list({ limit: 10, dstIp: "10.0.0.2" }).length).toBe(2);
        expect(repo.list({ limit: 10, proto: "udp" }).length).toBe(1);
        expect(repo.list({ limit: 10, deviceId: "dev-x" }).length).toBe(1);
        expect(repo.count()).toBe(3);
    });

    test("retention prunes by last_at age", () => {
        const { repo } = makeRepo();
        repo.upsertMany([
            insert({ dstIp: "10.0.0.2", lastAt: iso(BASE_MS - 40 * 86_400_000) }), // 40 days old
            insert({ dstIp: "10.0.0.3", lastAt: iso(BASE_MS) }),
        ]);
        const cutoff = iso(BASE_MS - 30 * 86_400_000);
        expect(repo.pruneBefore(cutoff)).toBe(1);
        expect(repo.count()).toBe(1);
    });
});

describe("CaptureSourceRepo (commit U)", () => {
    test("the engine registry keeps exactly one row — interface changes replace, not accumulate", () => {
        const db = openDatabase(":memory:");
        runMigrations(db, BUNDLED_MIGRATIONS_DIR);
        const sources = new CaptureSourceRepo(db);

        sources.upsertEngine('{"running":false}', null, false, iso(BASE_MS));
        sources.upsertEngine('{"running":true,"interface":"eth0"}', "eth0", true, iso(BASE_MS + 1000));
        // Same interface again: same single row, newest snapshot.
        sources.upsertEngine('{"running":false}', "eth0", false, iso(BASE_MS + 2000));

        const rows = sources.list();
        expect(rows.length).toBe(1); // the engine captures on ONE interface at a time
        const eth0 = rows[0];
        expect(eth0.interface).toBe("eth0");
        expect(eth0.active).toBe(false);
        expect(eth0.status_json).toBe('{"running":false}');
        expect(eth0.last_seen_at).toBe(iso(BASE_MS + 2000));
    });

    test("recordEngineError stores the failure verbatim and clears on the next success", () => {
        const db = openDatabase(":memory:");
        runMigrations(db, BUNDLED_MIGRATIONS_DIR);
        const sources = new CaptureSourceRepo(db);

        sources.upsertEngine('{"running":true}', "eth0", true, iso(BASE_MS));
        expect(sources.list()[0].error).toBeNull();

        sources.recordEngineError("engine at http://x is unreachable (timed out)");
        const after = sources.list()[0];
        expect(after.error).toBe("engine at http://x is unreachable (timed out)");
        expect(after.active).toBe(true); // last-known flag survives an unreachable poll

        sources.upsertEngine('{"running":true}', "eth0", true, iso(BASE_MS + 1000));
        expect(sources.list()[0].error).toBeNull(); // a good poll clears it
    });
});

describe("FlowIngest (commit U)", () => {
    test("an unconfigured engine is a no-op — nothing fetched, nothing claimed", async () => {
        const source = new FakeSource({ configured: false });
        const { db, ingest } = makeIngest(source);

        const report = await ingest.runOnce();
        expect(report.ok).toBe(true);
        expect(report.fetched).toBe(0);
        expect(report.upserted).toBe(0);
        expect(report.error).toBeNull();
        expect(source.statusCalls).toBe(0); // not even asked
        expect(new TrafficFlowRepo(db).count()).toBe(0);
        expect(new CaptureSourceRepo(db).list().length).toBe(0); // no registry row either
    });

    test("idle capture: status is recorded, flows are NOT fetched", async () => {
        const source = new FakeSource();
        source.status = makeStatus({ running: false, interface: null });
        const { db, ingest } = makeIngest(source);

        const report = await ingest.runOnce();
        expect(report.ok).toBe(true);
        expect(report.captureRunning).toBe(false);
        expect(source.flowCalls).toBe(0); // an empty table read would be stored as "the traffic" — a lie
        expect(new TrafficFlowRepo(db).count()).toBe(0);

        const row = new CaptureSourceRepo(db).list()[0];
        expect(row.kind).toBe("engine_capture");
        expect(row.interface).toBeNull();
        expect(row.active).toBe(false);
        expect(row.error).toBeNull();
    });

    test("running capture: flows land in the mirror with snapshot device links", async () => {
        const source = new FakeSource();
        source.flowLog = [
            makeFlow(),
            makeFlow({ src_ip: "192.168.1.1", dst_ip: "224.0.0.251", proto: "udp", src_port: 5353, dst_port: 5353, service: "mdns", direction: "segment" }),
        ];
        const { db, ingest } = makeIngest(source);
        seedDevice(db, "192.168.1.50");

        const report = await ingest.runOnce();
        expect(report.ok).toBe(true);
        expect(report.captureRunning).toBe(true);
        expect(report.fetched).toBe(2);
        expect(report.upserted).toBe(2);

        const repo = new TrafficFlowRepo(db);
        const rows = repo.list({ limit: 10 });
        expect(rows.length).toBe(2);
        const out = rows.find((r) => r.srcIp === "192.168.1.50")!;
        expect(out.srcDeviceId).toBe("dev-192.168.1.50"); // resolved at ingest
        expect(out.dstDeviceId).toBeNull(); // gateway not in devices — stays NULL, honestly
        const seg = rows.find((r) => r.direction === "segment")!;
        expect(seg.service).toBe("mdns"); // engine guess, stored as-is
        expect(seg.captureSource).toBe("datalink");

        // The registry row mirrors the engine's actual state.
        const reg = new CaptureSourceRepo(db).list()[0];
        expect(reg.interface).toBe("eth0");
        expect(reg.active).toBe(true);
        expect(JSON.parse(reg.status_json!).frames_seen).toBe(12_345);
    });

    test("re-ingesting the same flows updates, never duplicates", async () => {
        const source = new FakeSource();
        source.flowLog = [makeFlow()];
        const { db, ingest } = makeIngest(source);

        await ingest.runOnce();
        source.flowLog = [makeFlow({ bytes: 4200, packets: 30, last_at: iso(BASE_MS + 9000) })];
        const second = await ingest.runOnce();
        expect(second.upserted).toBe(1);
        expect(new TrafficFlowRepo(db).count()).toBe(1);
        expect(new TrafficFlowRepo(db).list({ limit: 10 })[0].bytes).toBe(4200);
    });

    test("an engine failure is honest: error recorded on the registry, loop survives", async () => {
        const source = new FakeSource();
        const { db, ingest } = makeIngest(source);

        source.failWith = new Error("engine at http://172.28.0.1:8787 is unreachable (timed out)");
        const report = await ingest.runOnce();
        expect(report.ok).toBe(false);
        expect(report.error).toContain("unreachable");
        expect(report.upserted).toBe(0);

        const row = new CaptureSourceRepo(db).list()[0];
        expect(row.error).toContain("unreachable");
        expect(ingest.status().lastError).toContain("unreachable");

        // The next healthy tick clears it and works again.
        source.failWith = null;
        source.flowLog = [makeFlow()];
        const recovered = await ingest.runOnce();
        expect(recovered.ok).toBe(true);
        const fixed = new CaptureSourceRepo(db).list()[0];
        expect(fixed.error).toBeNull();
        expect(new TrafficFlowRepo(db).count()).toBe(1);
    });

    test("retention prunes old flow windows on each tick", async () => {
        const source = new FakeSource();
        source.flowLog = [makeFlow({ last_at: iso(BASE_MS - 40 * 86_400_000) })];
        const { db, ingest } = makeIngest(source, { retentionDays: 30 });
        // Anchor "now" so the cutoff is deterministic: BASE_MS is ~now.
        await ingest.runOnce();
        // The row's window closed 40 days ago → pruned this very tick.
        expect(new TrafficFlowRepo(db).count()).toBe(0);
        const report = ingest.status().lastReport!;
        expect(report.pruned).toBe(1);
    });
});