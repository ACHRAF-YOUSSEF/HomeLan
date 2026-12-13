import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { AlertRepo, DeviceRepo, DnsQueryRepo, ServiceSeedRepo } from "../src/db/repos";
import type { DnsHeuristicRow, DnsQueryInsert } from "../src/db/repos";
import { SecurityLoop } from "../src/services/security-loop";
import type { SecurityLoopOptions, SecurityLoopSource } from "../src/services/security-loop";
import { evaluateDnsHeuristics, shannonEntropy } from "../src/services/dns-heuristics";
import type { EngineAnomaly } from "../src/services/engine-client";

/**
 * Security-loop tests (commit Y). The engine source is a fake that mimics
 * the /v1/anomalies contract, so the loop logic — anomaly→alert mapping,
 * dedup + post-dismissal cooldown, the DNS heuristics, and the
 * suspicious-service join — is tested without a live engine or CAP_NET_RAW.
 *
 * DNS timestamps are relative to the real clock on purpose: the loop's
 * window query is `at >= now - window`, so fixture rows must land inside it.
 */

function iso(ms: number): string {
    return new Date(ms).toISOString();
}

/** A plausible engine finding (the wire shape from crates anomaly.rs). */
function makeAnomaly(overrides: Partial<EngineAnomaly> = {}): EngineAnomaly {
    return {
        key: "ip_conflict:192.168.1.5",
        kind: "ip_conflict",
        summary: "two MAC addresses claimed 192.168.1.5 within 10 minutes",
        detail:
            "192.168.1.5 was seen at aa:bb:cc:dd:ee:ff and at 11:22:33:44:55:66 inside the 10-minute conflict window — a suspicion, not a confirmed attack: a NIC swap, a VM/container migration, or proxy ARP can look exactly like this",
        confidence: "medium",
        first_at: iso(Date.now() - 60_000),
        last_at: iso(Date.now()),
        count: 2,
        evidence: {
            ip: "192.168.1.5",
            mac_a: "aa:bb:cc:dd:ee:ff",
            mac_b: "11:22:33:44:55:66",
            observed_via: "engine_capture",
        },
        ...overrides,
    };
}

/** A query row for the end-to-end tests (via DnsQueryRepo.insertMany). */
function makeDnsInsert(overrides: Partial<DnsQueryInsert> = {}): DnsQueryInsert {
    return {
        provider: "adguard",
        clientIp: "192.168.1.50",
        clientName: null,
        clientDeviceId: null,
        domain: "example.com",
        qtype: "A",
        qclass: "IN",
        responseStatus: "NOERROR",
        reason: "",
        blocked: false,
        answers: ["93.184.216.34"],
        cached: false,
        elapsedMs: 5,
        upstream: "1.1.1.1:53",
        rules: [],
        answerDnssec: null,
        proto: "udp",
        at: iso(Date.now()),
        ...overrides,
    };
}

/** A row for the pure evaluator (no repo round-trip). */
function makeHeuristicRow(overrides: Partial<DnsHeuristicRow> = {}): DnsHeuristicRow {
    return {
        clientIp: "192.168.1.50",
        clientDeviceId: null,
        clientName: null,
        domain: "example.com",
        responseStatus: "NOERROR",
        at: iso(Date.now()),
        ...overrides,
    };
}

/** 32 hex chars of deterministic "randomness" — entropy ≈ 3.9 bits/char. */
const RANDOM_LABEL = "a3f9c2e8b1d407f6a5c9e2d8b1f407c6";

/**
 * Queries shaped like DNS tunnelling: long random subdomains concentrated
 * under one attacker-owned 2-label domain (the suffix the heuristic groups
 * by — a real tunnel sits under a domain the operator of the tunnel owns).
 */
function tunnelQueries(count: number, label: string): DnsHeuristicRow[] {
    return Array.from({ length: count }, (_, i) =>
        makeHeuristicRow({ domain: `${label}${i}.evil-tunnel.com` }),
    );
}

class FakeSource implements SecurityLoopSource {
    configuredFlag = true;
    anomalyLog: EngineAnomaly[] = [];
    anomalyCalls = 0;
    failWith: Error | null = null;

    constructor(init: { configured?: boolean } = {}) {
        this.configuredFlag = init.configured ?? true;
    }

    get configured(): boolean {
        return this.configuredFlag;
    }

    async anomalies() {
        this.anomalyCalls++;
        if (this.failWith) throw this.failWith;
        return {
            anomalies: this.anomalyLog,
            count: this.anomalyLog.length,
            visibility_note: "datalink capture sees broadcast/multicast and this host's own unicast only",
        };
    }
}

function makeLoop(source: SecurityLoopSource, options: SecurityLoopOptions = {}) {
    const db = openDatabase(":memory:");
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const alerts = new AlertRepo(db);
    const devices = new DeviceRepo(db);
    const dnsQueries = new DnsQueryRepo(db);
    const seeds = new ServiceSeedRepo(db);
    const raised: ReturnType<AlertRepo["raise"]>[] = [];
    const loop = new SecurityLoop(
        source,
        { alerts, devices, dnsQueries, seeds, onAlertRaised: (alert) => raised.push(alert) },
        options,
    );
    return { db, alerts, devices, dnsQueries, seeds, raised, loop };
}

function seedDevice(db: ReturnType<typeof openDatabase>, ip: string, id = `dev-${ip}`): void {
    db.query("INSERT INTO devices (id, ip) VALUES (?, ?)").run(id, ip);
}

/** A device row carrying a recorded open-port list (the scan's output). */
function seedScanDevice(
    db: ReturnType<typeof openDatabase>,
    opts: { id: string; ip: string; name?: string; openPorts: number[] },
): void {
    db.query("INSERT INTO devices (id, ip, name, open_ports) VALUES (?, ?, ?, ?)").run(
        opts.id,
        opts.ip,
        opts.name ?? null,
        JSON.stringify(opts.openPorts),
    );
}

/** Bulk-insert DNS rows with distinct timestamps spread over the last few
 *  minutes, so the UNIQUE key never collides and the window stays intact. */
function insertDnsRows(dnsQueries: DnsQueryRepo, rows: DnsQueryInsert[]): void {
    const spread = rows.map((row, i) => ({ ...row, at: iso(Date.now() - (rows.length - i) * 1000) }));
    dnsQueries.insertMany(spread);
}

// ---------------------------------------------------------------------------
// Pure heuristics
// ---------------------------------------------------------------------------

describe("shannonEntropy", () => {
    test("empty and repeated-character labels score 0", () => {
        expect(shannonEntropy("")).toBe(0);
        expect(shannonEntropy("aaaaaaaa")).toBe(0);
    });

    test("digits score ~log2(10), below the tunneling threshold", () => {
        // Pure-numeric tracking IDs must not trip the tunneling heuristic.
        expect(shannonEntropy("1234567890")).toBeCloseTo(Math.log2(10), 5);
        expect(shannonEntropy("1234567890")).toBeLessThan(3.5);
    });

    test("random-looking hex scores above the tunneling threshold", () => {
        expect(shannonEntropy(RANDOM_LABEL)).toBeGreaterThan(3.5);
    });
});

describe("evaluateDnsHeuristics", () => {
    test("volume trips at the threshold and not below it", () => {
        const rows = Array.from({ length: 600 }, (_, i) => makeHeuristicRow({ domain: `q${i}.example.com` }));
        expect(evaluateDnsHeuristics(rows).map((f) => f.heuristic)).toEqual(["volume"]);
        expect(evaluateDnsHeuristics(rows.slice(0, 599))).toEqual([]);
        expect(evaluateDnsHeuristics(rows, { volumeThreshold: 100 })[0].confidence).toBe("low");
    });

    test("NXDOMAIN rate needs both the minimum count and the rate", () => {
        const half = Array.from({ length: 50 }, (_, i) =>
            makeHeuristicRow({ domain: `q${i}.example.com`, responseStatus: i < 25 ? "NXDOMAIN" : "NOERROR" }),
        );
        const findings = evaluateDnsHeuristics(half);
        expect(findings.map((f) => f.heuristic)).toEqual(["nxdomain_rate"]);
        expect(findings[0].evidence.nxdomain).toBe(25);

        const low = half.map((row, i) => ({ ...row, responseStatus: i < 10 ? "NXDOMAIN" : "NOERROR" }));
        expect(evaluateDnsHeuristics(low)).toEqual([]);

        // All NXDOMAIN but under the minimum query count: no finding.
        const few = Array.from({ length: 39 }, (_, i) =>
            makeHeuristicRow({ domain: `q${i}.example.com`, responseStatus: "NXDOMAIN" }),
        );
        expect(evaluateDnsHeuristics(few)).toEqual([]);
    });

    test("tunneling composite fires on concentrated long high-entropy labels", () => {
        const findings = evaluateDnsHeuristics(tunnelQueries(30, RANDOM_LABEL));
        expect(findings.map((f) => f.heuristic)).toEqual(["tunneling"]);
        expect(findings[0].confidence).toBe("medium");
        expect(findings[0].evidence.suffix).toBe("evil-tunnel.com");
        expect(findings[0].evidence.queries).toBe(30);
    });

    test("tunneling stays quiet on short labels, low counts, splits, repeats", () => {
        // Short leftmost labels: no long-label signal.
        expect(evaluateDnsHeuristics(tunnelQueries(30, "abc"))).toEqual([]);
        // Under the per-suffix query minimum.
        expect(evaluateDnsHeuristics(tunnelQueries(24, RANDOM_LABEL))).toEqual([]);
        // Split across two attacker domains: neither group reaches the minimum.
        const split = [
            ...Array.from({ length: 15 }, (_, i) => makeHeuristicRow({ domain: `${RANDOM_LABEL}${i}.one-evil.com` })),
            ...Array.from({ length: 15 }, (_, i) => makeHeuristicRow({ domain: `${RANDOM_LABEL}${i}.two-evil.com` })),
        ];
        expect(evaluateDnsHeuristics(split)).toEqual([]);
        // One repeated label: entropy 0, however many queries.
        const repeated = Array.from({ length: 30 }, () =>
            makeHeuristicRow({ domain: `${"a".repeat(32)}.repeat-evil.com` }),
        );
        expect(evaluateDnsHeuristics(repeated)).toEqual([]);
        // Single-label names carry no suffix signal at all.
        expect(evaluateDnsHeuristics(Array.from({ length: 40 }, () => makeHeuristicRow({ domain: "localhost" })))).toEqual([]);
    });

    test("findings are grouped per client IP with name/device snapshots", () => {
        const rows = [
            ...Array.from({ length: 600 }, (_, i) =>
                makeHeuristicRow({ clientIp: "192.168.1.50", clientName: "tv", clientDeviceId: "dev-tv", domain: `q${i}.example.com` }),
            ),
            ...Array.from({ length: 600 }, (_, i) => makeHeuristicRow({ clientIp: "192.168.1.51", domain: `q${i}.example.com` })),
        ];
        const findings = evaluateDnsHeuristics(rows);
        expect(findings).toHaveLength(2);
        const tv = findings.find((f) => f.clientIp === "192.168.1.50");
        expect(tv?.clientName).toBe("tv");
        expect(tv?.clientDeviceId).toBe("dev-tv");
        expect(tv?.summary).toContain("tv (192.168.1.50)");
    });
});

describe("DnsQueryRepo.windowRows", () => {
    test("returns only rows at/after the cutoff, newest first, capped", () => {
        const db = openDatabase(":memory:");
        runMigrations(db, BUNDLED_MIGRATIONS_DIR);
        const repo = new DnsQueryRepo(db);
        const now = Date.now();
        repo.insertMany([
            makeDnsInsert({ at: iso(now - 60_000), domain: "newest.example.com" }),
            makeDnsInsert({ at: iso(now - 120_000), domain: "middle.example.com" }),
            makeDnsInsert({ at: iso(now - 30 * 60_000), domain: "old.example.com" }),
        ]);
        const window = repo.windowRows({ sinceIso: iso(now - 15 * 60_000), limit: 10 });
        expect(window.map((row) => row.domain)).toEqual(["newest.example.com", "middle.example.com"]);

        const capped = repo.windowRows({ sinceIso: iso(now - 60 * 60_000), limit: 2 });
        expect(capped).toHaveLength(2);
        expect(capped[0].domain).toBe("newest.example.com");
    });
});

// ---------------------------------------------------------------------------
// SecurityLoop — engine anomalies
// ---------------------------------------------------------------------------

describe("SecurityLoop — engine anomalies", () => {
    test("maps an ip_conflict finding onto an alert with the engine's wording", async () => {
        const source = new FakeSource();
        source.anomalyLog = [makeAnomaly()];
        const { alerts, raised, loop } = makeLoop(source);

        const report = await loop.runOnce();

        expect(report.engine).toEqual({ ok: true, fetched: 1, raised: 1, error: null });
        expect(report.ok).toBe(true);
        expect(raised).toHaveLength(1);

        const [alert] = alerts.list();
        expect(alert.kind).toBe("ip_conflict");
        expect(alert.dedupKey).toBe("ip_conflict:192.168.1.5");
        expect(alert.confidence).toBe("medium");
        expect(alert.detector).toBe("engine_anomaly");
        // The finding is about a conflict, not one device: no guessed link.
        expect(alert.deviceId).toBeNull();
        expect(alert.targetLabel).toBe("192.168.1.5");
        expect(alert.message).toBe("two MAC addresses claimed 192.168.1.5 within 10 minutes");
        expect(alert.evidence).toMatchObject({
            ip: "192.168.1.5",
            mac_a: "aa:bb:cc:dd:ee:ff",
            mac_b: "11:22:33:44:55:66",
            observed_via: "engine_capture",
            count: 2,
        });
        expect(alert.evidence?.detail).toContain("suspicion, not a confirmed attack");
        expect(loop.status().raisedTotal).toBe(1);
    });

    test("rogue_dhcp targets the assigned IP", async () => {
        const source = new FakeSource();
        source.anomalyLog = [
            makeAnomaly({
                key: "rogue_dhcp:192.168.1.77",
                kind: "rogue_dhcp",
                summary: "two DHCP servers answered for 192.168.1.77",
                evidence: {
                    assigned_ip: "192.168.1.77",
                    server_mac_a: "aa:aa:aa:aa:aa:aa",
                    server_mac_b: "bb:bb:bb:bb:bb:bb",
                    client_mac: "cc:cc:cc:cc:cc:cc",
                    observed_via: "engine_capture",
                },
            }),
        ];
        const { alerts, loop } = makeLoop(source);
        await loop.runOnce();
        const [alert] = alerts.list();
        expect(alert.kind).toBe("rogue_dhcp");
        expect(alert.targetLabel).toBe("192.168.1.77");
    });

    test("a live alert suppresses the next tick's duplicate", async () => {
        const source = new FakeSource();
        source.anomalyLog = [makeAnomaly()];
        const { alerts, loop } = makeLoop(source);

        await loop.runOnce();
        const second = await loop.runOnce();

        expect(alerts.list()).toHaveLength(1);
        expect(second.engine.raised).toBe(0);
    });

    test("a dismissed finding re-arms once the cooldown has passed", async () => {
        const source = new FakeSource();
        source.anomalyLog = [makeAnomaly()];
        const { alerts, loop } = makeLoop(source, { raiseCooldownMs: 0 });

        await loop.runOnce();
        const [first] = alerts.list();
        expect(alerts.dismissById(first.id, iso(Date.now()))).toBe(true);

        await loop.runOnce();
        expect(alerts.list()).toHaveLength(2); // the condition persists → re-armed
    });

    test("the cooldown holds a dismissed finding back", async () => {
        const source = new FakeSource();
        source.anomalyLog = [makeAnomaly()];
        const { alerts, loop } = makeLoop(source, { raiseCooldownMs: 3_600_000 });

        await loop.runOnce();
        const [first] = alerts.list();
        alerts.dismissById(first.id, iso(Date.now()));

        const report = await loop.runOnce();
        expect(alerts.list()).toHaveLength(1); // dismissal respected this tick
        expect(report.engine.raised).toBe(0);
    });

    test("an unknown engine kind is skipped honestly, never relabeled", async () => {
        const source = new FakeSource();
        source.anomalyLog = [makeAnomaly({ kind: "future_kind" as EngineAnomaly["kind"] })];
        const { alerts, loop } = makeLoop(source);

        const report = await loop.runOnce();

        expect(alerts.list()).toHaveLength(0);
        expect(report.engine).toEqual({ ok: true, fetched: 1, raised: 0, error: null });
    });

    test("an unconfigured engine no-ops the section without polling", async () => {
        const source = new FakeSource({ configured: false });
        const { dnsQueries, alerts, loop } = makeLoop(source);
        insertDnsRows(
            dnsQueries,
            Array.from({ length: 600 }, (_, i) => makeDnsInsert({ domain: `q${i}.example.com` })),
        );

        const report = await loop.runOnce();

        expect(source.anomalyCalls).toBe(0);
        expect(report.engine).toEqual({ ok: true, fetched: 0, raised: 0, error: null });
        // The local sections still run — the loop is not engine-only.
        expect(report.dns.raised).toBe(1);
        expect(alerts.list()[0].kind).toBe("dns_anomaly");
    });

    test("an unreachable engine errors its section without blocking the others", async () => {
        const source = new FakeSource();
        source.failWith = new Error("engine unreachable");
        const { alerts, loop, db } = makeLoop(source);
        seedScanDevice(db, { id: "dev-scan", ip: "192.168.1.9", openPorts: [23] });

        const report = await loop.runOnce();

        expect(report.engine.ok).toBe(false);
        expect(report.engine.error).toBe("engine unreachable");
        expect(report.services.raised).toBe(1); // the local section still ran
        expect(report.ok).toBe(false);
        expect(alerts.list().map((a) => a.kind)).toContain("suspicious_service");
    });
});

// ---------------------------------------------------------------------------
// SecurityLoop — DNS heuristics end to end
// ---------------------------------------------------------------------------

describe("SecurityLoop — DNS heuristics", () => {
    test("a volume spike raises a low-confidence dns_anomaly alert", async () => {
        const { db, dnsQueries, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        // The snapshot device id must exist: dns_queries.client_device_id is
        // a foreign key to devices(id).
        seedDevice(db, "192.168.1.50", "dev-tv");
        insertDnsRows(
            dnsQueries,
            Array.from({ length: 600 }, (_, i) =>
                makeDnsInsert({ clientName: "tv", clientDeviceId: "dev-tv", domain: `q${i}.example.com` }),
            ),
        );

        const report = await loop.runOnce();

        expect(report.dns).toMatchObject({ ok: true, clients: 1, findings: 1, raised: 1, error: null });
        const [alert] = alerts.list();
        expect(alert.kind).toBe("dns_anomaly");
        expect(alert.detector).toBe("dns_heuristic");
        expect(alert.confidence).toBe("low");
        expect(alert.dedupKey).toBe("dns_anomaly:192.168.1.50:volume");
        expect(alert.deviceId).toBe("dev-tv"); // the mirror's ingest-time snapshot
        expect(alert.targetLabel).toBe("tv (192.168.1.50)");
        expect(alert.message).toContain("sustained high DNS query volume");
        expect(alert.evidence?.window_minutes).toBe(15);
    });

    test("a volume spike without a snapshot falls back to a live IP lookup", async () => {
        const { db, dnsQueries, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        seedDevice(db, "192.168.1.50", "dev-live");
        insertDnsRows(
            dnsQueries,
            Array.from({ length: 600 }, (_, i) => makeDnsInsert({ domain: `q${i}.example.com` })),
        );

        await loop.runOnce();

        expect(alerts.list()[0].deviceId).toBe("dev-live");
        expect(alerts.list()[0].targetLabel).toBe("192.168.1.50");
    });

    test("an NXDOMAIN run raises its own keyed alert", async () => {
        const { dnsQueries, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        insertDnsRows(
            dnsQueries,
            Array.from({ length: 50 }, (_, i) =>
                makeDnsInsert({ domain: `d${i}.example.com`, responseStatus: i < 25 ? "NXDOMAIN" : "NOERROR" }),
            ),
        );

        await loop.runOnce();

        const [alert] = alerts.list();
        expect(alert.dedupKey).toBe("dns_anomaly:192.168.1.50:nxdomain_rate");
        expect(alert.confidence).toBe("low");
        expect(alert.message).toContain("NXDOMAIN");
    });

    test("a tunneling pattern raises a medium-confidence alert", async () => {
        const { dnsQueries, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        insertDnsRows(
            dnsQueries,
            tunnelQueries(30, RANDOM_LABEL).map((row) => makeDnsInsert({ domain: row.domain })),
        );

        await loop.runOnce();

        const [alert] = alerts.list();
        expect(alert.dedupKey).toBe("dns_anomaly:192.168.1.50:tunneling");
        expect(alert.confidence).toBe("medium");
        expect(alert.evidence?.suffix).toBe("evil-tunnel.com");
    });

    test("rows outside the window never count", async () => {
        const { dnsQueries, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        // 600 rows, all 30 minutes old: well outside the 15-minute window.
        dnsQueries.insertMany(
            Array.from({ length: 600 }, (_, i) =>
                makeDnsInsert({ domain: `q${i}.example.com`, at: iso(Date.now() - 30 * 60_000 - i * 1000) }),
            ),
        );

        const report = await loop.runOnce();

        expect(report.dns.clients).toBe(0);
        expect(report.dns.findings).toBe(0);
        expect(alerts.list()).toHaveLength(0);
    });
});

// ---------------------------------------------------------------------------
// SecurityLoop — suspicious services
// ---------------------------------------------------------------------------

describe("SecurityLoop — suspicious services", () => {
    test("a curated suspicious port raises an exposure finding, not a verdict", async () => {
        const { db, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        seedScanDevice(db, { id: "dev-laptop", ip: "192.168.1.30", name: "old-laptop", openPorts: [23, 80, 443] });

        const report = await loop.runOnce();

        expect(report.services).toMatchObject({ ok: true, checked: 1, findings: 1, raised: 1, error: null });
        const [alert] = alerts.list();
        expect(alert.kind).toBe("suspicious_service");
        expect(alert.detector).toBe("service_scan");
        // Deterministic inputs (scan result × curated list): no confidence.
        expect(alert.confidence).toBeNull();
        expect(alert.deviceId).toBe("dev-laptop");
        expect(alert.targetLabel).toBe("old-laptop (192.168.1.30)");
        expect(alert.dedupKey).toBe("suspicious_service:dev-laptop:23/tcp");
        expect(alert.message).toContain("telnet");
        expect(alert.message).toContain("not evidence of compromise");
        expect(alert.evidence).toMatchObject({ port: 23, protocol: "tcp", service: "telnet", device_ip: "192.168.1.30" });
    });

    test("normal and unflagged ports raise nothing", async () => {
        const { db, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        // 445/3389/mongodb are deliberately not on the curated list.
        seedScanDevice(db, { id: "dev-win", ip: "192.168.1.40", openPorts: [135, 445, 3389, 27017] });
        // A device with no recorded scan is never checked.
        seedDevice(db, "192.168.1.41");

        const report = await loop.runOnce();

        expect(report.services.checked).toBe(1);
        expect(report.services.findings).toBe(0);
        expect(alerts.list()).toHaveLength(0);
    });

    test("the docker daemon port (unauthenticated by default) raises", async () => {
        const { db, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        seedScanDevice(db, { id: "dev-dev", ip: "192.168.1.60", openPorts: [2375] });

        await loop.runOnce();

        const [alert] = alerts.list();
        expect(alert.dedupKey).toBe("suspicious_service:dev-dev:2375/tcp");
        expect(alert.evidence?.service).toBe("docker");
    });

    test("a dismissed service finding re-arms only after the cooldown", async () => {
        const { db, alerts, loop } = makeLoop(new FakeSource({ configured: false }));
        seedScanDevice(db, { id: "dev-tel", ip: "192.168.1.31", openPorts: [23] });

        await loop.runOnce();
        const [first] = alerts.list();
        alerts.dismissById(first.id, iso(Date.now()));

        // Default cooldown (1 h): the still-open port must not re-alert next tick.
        const report = await loop.runOnce();
        expect(alerts.list()).toHaveLength(1);
        expect(report.services.raised).toBe(0);
    });
});

// ---------------------------------------------------------------------------
// SecurityLoop — lifecycle
// ---------------------------------------------------------------------------

describe("SecurityLoop — lifecycle", () => {
    test("status is honest before the first tick", () => {
        const { loop } = makeLoop(new FakeSource());
        const status = loop.status();
        expect(status.running).toBe(true); // not stopped, even before start()
        expect(status.lastRunAt).toBeNull();
        expect(status.lastError).toBeNull();
        expect(status.raisedTotal).toBe(0);
        expect(status.lastReport).toBeNull();
    });

    test("the timer loop runs ticks and stops cleanly", async () => {
        const { loop } = makeLoop(new FakeSource(), { pollIntervalMs: 5 });
        loop.start();
        loop.start(); // idempotent
        await new Promise((resolve) => setTimeout(resolve, 40));
        loop.stop();
        loop.stop(); // idempotent

        const status = loop.status();
        expect(status.running).toBe(false);
        expect(status.lastRunAt).not.toBeNull();
        expect(status.lastReport?.ok).toBe(true);
    });
});