import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import type { Database } from "bun:sqlite";
import { openDatabase } from "../src/db/index";
import { runMigrations } from "../src/db/migrations";
import { AlertRepo, AuditRepo, DeviceEventRepo, DeviceRepo, DnsProviderRepo, DnsQueryRepo, DnsSyncStateRepo, GroupRepo, IdentityRepo, ImportLedger, PolicyRepo, ScanRepo, ServiceSeedRepo, SessionRepo, UserRepo } from "../src/db/repos";
import type { DnsQueryInsert } from "../src/db/repos";
import { importJsonState } from "../src/db/importer";
import type { DeviceRecord, ScannedDevice } from "../src/shared/types";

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

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterAll(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------

describe("migrations", () => {
    test("a fresh database gets the full schema (Phases 1–7), recorded in the ledger", () => {
        const db = openDatabase(":memory:");
        const applied = runMigrations(db, MIGRATIONS_DIR);
        expect(applied).toBe(12);

        const ledger = db.query("SELECT version, name FROM schema_migrations").all() as Array<{ version: number; name: string }>;
        expect(ledger).toHaveLength(12);
        expect(ledger.map((entry) => entry.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

        const tables = new Set(
            (db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((t) => t.name),
        );
        for (const expected of ["schema_migrations", "users", "sessions", "devices", "device_groups", "device_group_members", "scans", "scan_devices", "audit_logs", "import_ledger", "system_settings", "device_identities", "device_events", "service_seeds", "alerts", "dns_providers", "dns_queries", "policies", "policy_assignments", "policy_history", "dns_sync_state", "traffic_flows", "capture_sources", "announcements", "attendance_devices", "attendance_events"]) {
            expect(tables.has(expected)).toBe(true);
        }

        // Commit I: devices carries the MAC provenance attribute.
        const columns = (db.query("PRAGMA table_info(devices)").all() as Array<{ name: string }>);
        expect(columns.map((c) => c.name)).toContain("mac_local");
        // Commit J: devices carries the identity ambiguity flag.
        expect(columns.map((c) => c.name)).toContain("identity_ambiguous");
        // Commit J: group memberships are keyed by device UUID, not IP.
        const memberColumns = (db.query("PRAGMA table_info(device_group_members)").all() as Array<{ name: string }>).map((c) => c.name);
        expect(memberColumns).toContain("device_id");
        expect(memberColumns).not.toContain("ip");
    });

    test("re-running migrations is a no-op", () => {
        const db = freshDb();
        expect(runMigrations(db, MIGRATIONS_DIR)).toBe(0);
        expect(runMigrations(db, MIGRATIONS_DIR)).toBe(0);
    });

    test("a failing migration rolls back entirely and leaves no ledger entry", () => {
        const dir = tempDir("pw-mig-bad-");
        writeFileSync(join(dir, "001_bad.sql"), "CREATE TABLE half_done (x INTEGER);\nTHIS IS NOT SQL;\n");
        const db = openDatabase(":memory:");
        expect(() => runMigrations(db, dir)).toThrow();

        expect((db.query("SELECT count(*) AS n FROM schema_migrations").get() as { n: number }).n).toBe(0);
        const tables = (db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'half_done'").all() as unknown[]).length;
        expect(tables).toBe(0);
    });

    test("migrations apply in version order across multiple files", () => {
        const dir = tempDir("pw-mig-multi-");
        // `a.x` is the PK so b's REFERENCES is a real, resolvable key — an
        // FK to a non-key column is a schema defect foreign_key_check flags.
        writeFileSync(join(dir, "001_a.sql"), "CREATE TABLE a (x INTEGER PRIMARY KEY);");
        writeFileSync(join(dir, "002_b.sql"), "CREATE TABLE b (x INTEGER REFERENCES a(x));");
        const db = openDatabase(":memory:");
        expect(runMigrations(db, dir)).toBe(2);
        expect((db.query("SELECT count(*) AS n FROM schema_migrations").get() as { n: number }).n).toBe(2);
        // Foreign keys are on, so a childless insert into b must fail.
        expect(() => db.query("INSERT INTO b (x) VALUES (1)").run()).toThrow();
    });
});

describe("Categories & service seeds (commit L)", () => {
    test("004 rebuilds devices without losing rows or child data", () => {
        // Bring the schema to 003 only, seed a device with every kind of
        // child row, then let 004 run its DROP/RENAME rebuild. With FK
        // enforcement left on, that drop would cascade and silently destroy
        // the identity/event/group data — this test is the regression proof.
        const dir = tempDir("pw-mig-004-");
        const all = readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort();
        for (const file of all.slice(0, 3)) copyFileSync(join(MIGRATIONS_DIR, file), join(dir, file));
        const db = openDatabase(":memory:");
        expect(runMigrations(db, dir)).toBe(3);
        db.query(
            "INSERT INTO devices (id, ip, hostname, mac, category, trusted, reachable, connection_status, internet_access, open_ports) VALUES ('dev-1', '10.0.0.5', 'host-a', 'B8:27:EB:00:11:22:33', 'computer', 1, 1, 'online', 'unknown', '[22,443]')",
        ).run();
        db.query("INSERT INTO device_identities (device_id, kind, value, observation_source) VALUES ('dev-1', 'ip', '10.0.0.5', 'scan')").run();
        db.query("INSERT INTO device_identities (device_id, kind, value, observation_source) VALUES ('dev-1', 'mac', 'B8:27:EB:00:11:22:33', 'scan')").run();
        db.query("INSERT INTO device_events (device_id, kind, evidence, at) VALUES ('dev-1', 'ip_changed', '{\"from\":\"10.0.0.4\"}', '2026-01-02T00:00:00.000Z')").run();
        db.query("INSERT INTO device_groups (id, name) VALUES ('g1', 'office')").run();
        db.query("INSERT INTO device_group_members (group_id, device_id, added_at) VALUES ('g1', 'dev-1', '2026-01-01T00:00:00.000Z')").run();

        expect(runMigrations(db, MIGRATIONS_DIR)).toBe(9); // 004 + 005 + 006 + 007 + 008 + 009 + 010 + 011 + 012 remain

        // The device row survived field-for-field...
        const row = db.query("SELECT * FROM devices WHERE ip = '10.0.0.5'").get() as Record<string, unknown> | null;
        expect(row).not.toBeNull();
        expect(row?.id).toBe("dev-1");
        expect(row?.hostname).toBe("host-a");
        expect(row?.mac_local).toBe(0);
        expect(row?.trusted).toBe(1);
        expect(row?.open_ports).toBe("[22,443]");
        // ...and so did every child row of the dropped parent table.
        expect((db.query("SELECT count(*) AS n FROM device_identities").get() as { n: number }).n).toBe(2);
        expect((db.query("SELECT count(*) AS n FROM device_events").get() as { n: number }).n).toBe(1);
        expect((db.query("SELECT count(*) AS n FROM device_group_members").get() as { n: number }).n).toBe(1);

        // FK enforcement is intact after the rebuild: orphans are rejected.
        expect(() =>
            db.query("INSERT INTO device_identities (device_id, kind, value, observation_source) VALUES ('ghost', 'ip', '10.9.9.9', 'scan')").run(),
        ).toThrow();
    });

    test("010 flags exactly the curated suspicious TCP seeds", () => {
        const db = freshDb();
        // Tight curation: plaintext remote login (telnet), plaintext-credential
        // file transfer (ftp), legacy Windows sharing (netbios-ssn), legacy
        // weak crypto (pptp), and the unauthenticated-by-default docker
        // daemon. Normal LAN services (smb, rdp, mongodb, vnc, nfs, ipmi,
        // msrpc) stay unflagged — the detector must not cry wolf.
        const flagged = db
            .query("SELECT port, protocol FROM service_seeds WHERE suspicious = 1 ORDER BY port")
            .all() as Array<{ port: number; protocol: string }>;
        expect(flagged.map((row) => row.port)).toEqual([21, 23, 139, 1723, 2375]);
        // open_ports is a TCP scan result, so only TCP seeds can ever matter.
        expect(flagged.every((row) => row.protocol === "tcp")).toBe(true);
    });

    test("the category CHECK accepts the Phase 2 vocabulary and rejects anything else", () => {
        const db = freshDb();
        let n = 0;
        for (const category of ["network", "server", "nas", "camera", "media", "game_console"]) {
            n++;
            expect(() =>
                db.query("INSERT INTO devices (id, ip, category) VALUES (?, ?, ?)").run(crypto.randomUUID(), `10.0.0.${n}`, category),
            ).not.toThrow();
        }
        // The original six keep working too.
        expect(() =>
            db.query("INSERT INTO devices (id, ip, category) VALUES (?, ?, ?)").run(crypto.randomUUID(), "10.0.0.99", "router"),
        ).not.toThrow();
        // Anything outside the shared list is a schema error, not data.
        expect(() =>
            db.query("INSERT INTO devices (id, ip, category) VALUES (?, ?, ?)").run(crypto.randomUUID(), "10.0.0.100", "drone"),
        ).toThrow();
    });

    test("service_seeds ships well-known labels (hints only, never auto-categorizing)", () => {
        const db = freshDb();
        const seeds = new ServiceSeedRepo(db).list();
        expect(seeds.length).toBeGreaterThan(0);
        const find = (port: number, protocol: string) => seeds.find((s) => s.port === port && s.protocol === protocol);
        // The engine's probe ports are covered, plus discovery-adjacent seeds.
        expect(find(22, "tcp")?.name).toBe("ssh");
        expect(find(80, "tcp")?.name).toBe("http");
        expect(find(443, "tcp")?.name).toBe("https");
        expect(find(1900, "udp")?.name).toBe("ssdp");
        expect(find(5353, "udp")?.name).toBe("mdns");
        // (port, protocol) is the primary key: duplicates are rejected.
        expect(() => db.query("INSERT INTO service_seeds (port, protocol, name) VALUES (22, 'tcp', 'dupe')").run()).toThrow();
        // The protocol CHECK holds.
        expect(() => db.query("INSERT INTO service_seeds (port, protocol, name) VALUES (1, 'icmp', 'x')").run()).toThrow();
        // Seeds touch no device data: the registry is untouched by seeding.
        expect((db.query("SELECT count(*) AS n FROM devices").get() as { n: number }).n).toBe(0);
    });
});

describe("AlertRepo (commit M)", () => {
    function seedDevice(db: Database, ip: string): string {
        new DeviceRepo(db).insert(device(ip));
        return new DeviceRepo(db).idForIp(ip)!;
    }

    test("raiseUnknownDevice raises once; re-raising is a no-op", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const deviceId = seedDevice(db, "10.0.0.5");

        const raised = alerts.raiseUnknownDevice(deviceId, "Discovered 10.0.0.5", "2026-01-01T00:00:00.000Z");
        expect(raised).not.toBeNull();
        expect(raised?.kind).toBe("unknown_device");
        expect(raised?.status).toBe("open");
        expect(raised?.deviceIp).toBe("10.0.0.5");

        // Raise-once: a second discovery of the same device changes nothing.
        expect(alerts.raiseUnknownDevice(deviceId, "again", "2026-01-02T00:00:00.000Z")).toBeNull();
        expect((db.query("SELECT count(*) AS n FROM alerts").get() as { n: number }).n).toBe(1);
    });

    test("dismissal is sticky — re-discovery never re-opens a dismissed alert", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const deviceId = seedDevice(db, "10.0.0.5");
        alerts.raiseUnknownDevice(deviceId, "m", "2026-01-01T00:00:00.000Z");

        expect(alerts.dismissById(1, "2026-01-02T00:00:00.000Z")).toBe(true);
        expect(alerts.get(1)?.status).toBe("dismissed");
        expect(alerts.get(1)?.dismissedAt).toBe("2026-01-02T00:00:00.000Z");

        // A later sweep discovering the same device must not resurrect it.
        expect(alerts.raiseUnknownDevice(deviceId, "again", "2026-01-03T00:00:00.000Z")).toBeNull();
        expect(alerts.get(1)?.status).toBe("dismissed");
        // Idempotent re-dismiss: no error, nothing changed.
        expect(alerts.dismissById(1, "2026-01-04T00:00:00.000Z")).toBe(false);
        expect(alerts.get(1)?.dismissedAt).toBe("2026-01-02T00:00:00.000Z");
    });

    test("dismissOpenForDevice touches only open alerts and reports the count", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const idA = seedDevice(db, "10.0.0.5");
        const idB = seedDevice(db, "10.0.0.6");
        alerts.raiseUnknownDevice(idA, "a", "2026-01-01T00:00:00.000Z");
        alerts.raiseUnknownDevice(idB, "b", "2026-01-01T00:00:00.000Z");
        alerts.dismissById(2, "2026-01-02T00:00:00.000Z"); // B dismissed manually first

        expect(alerts.dismissOpenForDevice(idB, "2026-01-03T00:00:00.000Z")).toBe(0); // already dismissed
        expect(alerts.dismissOpenForDevice(idA, "2026-01-03T00:00:00.000Z")).toBe(1);
        expect(alerts.countOpen()).toBe(0);
        // Dismissed rows stay as history — neither vanishes.
        expect(alerts.list()).toHaveLength(2);
    });

    test("the alert follows the device UUID across an IP move (IP resolved live)", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        const alerts = new AlertRepo(db);
        devices.insert(device("10.0.0.5"));
        const deviceId = devices.idForIp("10.0.0.5")!;
        alerts.raiseUnknownDevice(deviceId, "Discovered 10.0.0.5", "2026-01-01T00:00:00.000Z");

        devices.moveIp("10.0.0.5", "10.0.0.9"); // DHCP move
        expect(alerts.getByDeviceId(deviceId)?.deviceIp).toBe("10.0.0.9"); // never stale
        expect(alerts.list()[0].deviceIp).toBe("10.0.0.9");
    });

    test("deleting a device cascades its alerts away", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        const alerts = new AlertRepo(db);
        devices.insert(device("10.0.0.5"));
        const deviceId = devices.idForIp("10.0.0.5")!;
        alerts.raiseUnknownDevice(deviceId, "m", "2026-01-01T00:00:00.000Z");

        db.query("DELETE FROM devices WHERE ip = '10.0.0.5'").run();
        expect((db.query("SELECT count(*) AS n FROM alerts").get() as { n: number }).n).toBe(0);
    });

    test("list puts open alerts first, dismissed kept as history", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const idA = seedDevice(db, "10.0.0.5");
        const idB = seedDevice(db, "10.0.0.6");
        alerts.raiseUnknownDevice(idA, "a", "2026-01-01T00:00:00.000Z");
        alerts.raiseUnknownDevice(idB, "b", "2026-01-01T00:00:00.000Z");
        alerts.dismissById(1, "2026-01-02T00:00:00.000Z"); // A dismissed

        const listed = alerts.list();
        expect(listed.map((a) => a.status)).toEqual(["open", "dismissed"]);
    });

    // -- model v2 (commit W) -------------------------------------------------

    test("009 backfills legacy alerts without inventing confidence", () => {
        // Bring the schema to 008 only, seed one open and one dismissed
        // legacy alert, then let 009's rebuild run: the new columns are
        // backfilled honestly — confidence NULL (deterministic kind),
        // detector 'discovery', target_label resolved to the device IP,
        // statuses and timestamps preserved.
        const dir = tempDir("pw-mig-009-");
        const all = readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort();
        for (const file of all.slice(0, 8)) copyFileSync(join(MIGRATIONS_DIR, file), join(dir, file));
        const db = openDatabase(":memory:");
        expect(runMigrations(db, dir)).toBe(8);
        db.query(
            "INSERT INTO devices (id, ip, hostname, category, trusted, reachable, connection_status, internet_access) VALUES ('dev-legacy', '10.0.0.77', NULL, 'unknown', 0, 0, 'never_seen', 'unknown')",
        ).run();
        db.query(
            "INSERT INTO devices (id, ip, hostname, category, trusted, reachable, connection_status, internet_access) VALUES ('dev-legacy-2', '10.0.0.78', NULL, 'unknown', 0, 0, 'never_seen', 'unknown')",
        ).run();
        db.query("INSERT INTO alerts (kind, device_id, message, status, created_at) VALUES ('unknown_device', 'dev-legacy', 'open one', 'open', '2026-01-01T00:00:00.000Z')").run();
        db.query("INSERT INTO alerts (kind, device_id, message, status, created_at, dismissed_at) VALUES ('unknown_device', 'dev-legacy-2', 'dismissed one', 'dismissed', '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z')").run();

        expect(runMigrations(db, MIGRATIONS_DIR)).toBe(4); // 009 + 010 + 011 + 012 remain

        const rows = db.query("SELECT * FROM alerts ORDER BY id").all() as Array<Record<string, unknown>>;
        expect(rows).toHaveLength(2);
        expect(rows[0].target_label).toBe("10.0.0.77");
        expect(rows[0].confidence).toBeNull(); // never fabricated for the deterministic kind
        expect(rows[0].detector).toBe("discovery");
        expect(rows[0].dedup_key).toBeNull();
        expect(rows[0].status).toBe("open");
        expect(rows[1].target_label).toBe("10.0.0.78");
        expect(rows[1].status).toBe("dismissed");
        expect(rows[1].dismissed_at).toBe("2026-01-02T00:00:00.000Z");
    });

    test("raise() dedupes live alerts by key; security kinds re-arm after dismissal", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const input = {
            kind: "ip_conflict" as const,
            targetLabel: "10.0.0.5 ↔ B8:27:EB:00:11:22:33",
            message: "Two MACs observed for one IP",
            confidence: "medium" as const,
            detector: "identity",
            evidence: { ip: "10.0.0.5", macs: ["B8:27:EB:00:11:22:33", "00:11:22:33:44:55:66"] },
            dedupKey: "ip_conflict:10.0.0.5",
            at: "2026-01-01T00:00:00.000Z",
        };

        const raised = alerts.raise(input);
        expect(raised).not.toBeNull();
        expect(raised?.confidence).toBe("medium");
        expect(raised?.evidence).toEqual(input.evidence); // structured proof round-trips
        expect(raised?.deviceIp).toBeNull(); // no device row — the label carries the subject
        expect(raised?.targetLabel).toBe(input.targetLabel);

        // A repeat observation while live collapses into the same alert.
        expect(alerts.raise({ ...input, at: "2026-01-01T00:01:00.000Z" })).toBeNull();
        expect((db.query("SELECT count(*) AS n FROM alerts").get() as { n: number }).n).toBe(1);

        // Acknowledged is still live — still deduped.
        expect(alerts.acknowledgeById(raised!.id, "2026-01-02T00:00:00.000Z")).toBe(true);
        expect(alerts.raise({ ...input, at: "2026-01-03T00:00:00.000Z" })).toBeNull();

        // Dismissal frees the key: a genuinely recurring condition may raise
        // afresh (the unknown_device stickiness is the code-level exception).
        expect(alerts.dismissById(raised!.id, "2026-01-04T00:00:00.000Z")).toBe(true);
        const rearmed = alerts.raise({ ...input, at: "2026-01-05T00:00:00.000Z" });
        expect(rearmed).not.toBeNull();
        expect(rearmed?.id).not.toBe(raised?.id);
        expect((db.query("SELECT count(*) AS n FROM alerts").get() as { n: number }).n).toBe(2);
    });

    test("acknowledge: open→acknowledged only, out of the badge, dismissable afterwards", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        alerts.raiseUnknownDevice(seedDevice(db, "10.0.0.5"), "m", "2026-01-01T00:00:00.000Z");

        expect(alerts.acknowledgeById(1, "2026-01-02T00:00:00.000Z")).toBe(true);
        expect(alerts.get(1)?.status).toBe("acknowledged");
        expect(alerts.get(1)?.acknowledgedAt).toBe("2026-01-02T00:00:00.000Z");
        expect(alerts.countOpen()).toBe(0); // acknowledged stays visible, out of the badge

        // Re-acknowledge is a no-op: the first ack timestamp stands.
        expect(alerts.acknowledgeById(1, "2026-01-03T00:00:00.000Z")).toBe(false);
        expect(alerts.get(1)?.acknowledgedAt).toBe("2026-01-02T00:00:00.000Z");

        // Acknowledged is still dismissable — dismissal is terminal.
        expect(alerts.dismissById(1, "2026-01-04T00:00:00.000Z")).toBe(true);
        expect(alerts.get(1)?.status).toBe("dismissed");
    });

    test("list ordering: open, then acknowledged, then dismissed", () => {
        const db = freshDb();
        const alerts = new AlertRepo(db);
        const idA = seedDevice(db, "10.0.0.5");
        const idB = seedDevice(db, "10.0.0.6");
        const idC = seedDevice(db, "10.0.0.7");
        alerts.raiseUnknownDevice(idA, "a", "2026-01-01T00:00:00.000Z");
        alerts.raiseUnknownDevice(idB, "b", "2026-01-01T00:00:00.000Z");
        alerts.raiseUnknownDevice(idC, "c", "2026-01-01T00:00:00.000Z");
        alerts.acknowledgeById(2, "2026-01-02T00:00:00.000Z");
        alerts.dismissById(3, "2026-01-03T00:00:00.000Z");

        expect(alerts.list().map((a) => a.status)).toEqual(["open", "acknowledged", "dismissed"]);
    });

    test("kind is a closed vocabulary today; unknown kinds are schema errors", () => {
        const db = freshDb();
        const deviceId = seedDevice(db, "10.0.0.5");
        expect(() =>
            db.query("INSERT INTO alerts (kind, device_id, message, status, created_at) VALUES ('suspicious', ?, 'x', 'open', 't')").run(deviceId),
        ).toThrow();
    });
});

describe("DeviceRepo", () => {
    test("insert + get round-trips every field", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.5", { hostname: "host-a", mac: "aa:bb:cc:dd:ee:ff", openPorts: [22, 80], name: "Lab PC", trusted: true, category: "computer" }));

        const record = repo.get("10.0.0.5");
        expect(record).toBeDefined();
        expect(record?.hostname).toBe("host-a");
        expect(record?.mac).toBe("aa:bb:cc:dd:ee:ff");
        expect(record?.openPorts).toEqual([22, 80]);
        expect(record?.name).toBe("Lab PC");
        expect(record?.trusted).toBe(true);
        expect(record?.category).toBe("computer");
        expect(record?.firstSeen).toBe("2026-01-01T00:00:00.000Z");
    });

    test("overlay-only rows survive with NULL timestamps and never_seen status", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.99", { firstSeen: "", lastSeen: "", reachable: false, connectionStatus: "never_seen", name: "Ghost" }));

        const record = repo.get("10.0.0.99");
        expect(record?.connectionStatus).toBe("never_seen");
        expect(record?.reachable).toBe(false);
        // Empty strings map to NULL in the DB and back to "" on the wire type.
        expect(record?.firstSeen).toBe("");
    });

    test("updateFromScan refreshes observations without clobbering admin fields", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.5", { name: "Lab PC", trusted: true, category: "computer", internetAccess: "blocked", blockReason: "blocked by admin", openPorts: [22] }));

        repo.updateFromScan(device("10.0.0.5", { hostname: "renamed", lastSeen: "2026-01-02T00:00:00.000Z" }), "10.0.0.0/24");

        const record = repo.get("10.0.0.5");
        expect(record?.hostname).toBe("renamed");
        expect(record?.lastSeen).toBe("2026-01-02T00:00:00.000Z");
        // Admin + control evidence untouched by a scan merge:
        expect(record?.name).toBe("Lab PC");
        expect(record?.trusted).toBe(true);
        expect(record?.internetAccess).toBe("blocked");
        expect(record?.blockReason).toBe("blocked by admin");
        expect(record?.openPorts).toEqual([22]);
        // first_seen is coalesced, never overwritten:
        expect(record?.firstSeen).toBe("2026-01-01T00:00:00.000Z");
    });

    test("setAdminFields writes only provided fields and null-clears names", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.5"));

        repo.setAdminFields("10.0.0.5", { name: "Workstation", category: "computer" });
        expect(repo.get("10.0.0.5")?.name).toBe("Workstation");
        expect(repo.get("10.0.0.5")?.category).toBe("computer");

        repo.setAdminFields("10.0.0.5", { name: null });
        expect(repo.get("10.0.0.5")?.name).toBeNull();
        expect(repo.get("10.0.0.5")?.category).toBe("computer"); // untouched
    });

    test("control + port fields apply only to known devices", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        expect(repo.setInternetAccess("9.9.9.9", "blocked", "x")).toBe(false);
        expect(repo.setOpenPorts("9.9.9.9", [80])).toBe(false);

        repo.insert(device("10.0.0.5"));
        expect(repo.setInternetAccess("10.0.0.5", "blocked", "blocked by admin")).toBe(true);
        expect(repo.get("10.0.0.5")?.internetAccess).toBe("blocked");
        expect(repo.setOpenPorts("10.0.0.5", [22, 443])).toBe(true);
        expect(repo.get("10.0.0.5")?.openPorts).toEqual([22, 443]);
    });

    test("markAbsentOffline only touches the swept subnet", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.5", { lastScanSubnet: "10.0.0.0/24" }));
        repo.insert(device("10.0.0.6", { lastScanSubnet: "10.0.0.0/24" }));
        repo.insert(device("192.168.1.5", { lastScanSubnet: "192.168.1.0/24" }));

        const marked = repo.markAbsentOffline("10.0.0.0/24", ["10.0.0.6"]);
        expect(marked).toBe(1);
        expect(repo.get("10.0.0.5")?.reachable).toBe(false);
        expect(repo.get("10.0.0.6")?.reachable).toBe(true);
        expect(repo.get("192.168.1.5")?.reachable).toBe(true); // different scope, untouched
    });

    test("enrichFromRouter fills only missing fields, never overwrites", () => {
        const db = freshDb();
        const repo = new DeviceRepo(db);
        repo.insert(device("10.0.0.5", { hostname: "known", mac: "aa:bb:cc:dd:ee:ff" }));

        expect(repo.enrichFromRouter("10.0.0.5", { hostname: "new-name", mac: "11:22:33:44:55:66", vendor: "Acme" })).toBe(true);
        const record = repo.get("10.0.0.5");
        expect(record?.hostname).toBe("known"); // existing values win
        expect(record?.mac).toBe("aa:bb:cc:dd:ee:ff");
        expect(record?.vendor).toBe("Acme"); // was NULL → filled

        expect(repo.enrichFromRouter("9.9.9.9", { mac: "11:22:33:44:55:66" })).toBe(false); // unknown IP
    });

    test("CHECK constraints reject invalid enums", () => {
        const db = freshDb();
        expect(() =>
            db.query("INSERT INTO devices (id, ip, category) VALUES ('x', '1.2.3.4', 'fridge')").run(),
        ).toThrow();
    });
});

describe("GroupRepo", () => {
    test("create, list, add and remove members; deletion cascades", () => {
        const db = freshDb();
        const repo = new GroupRepo(db);
        const group = repo.createGroup("g1", "Printers");
        expect(group.memberIps).toEqual([]);

        expect(repo.addMember("g1", "10.0.0.10")).toBe(true);
        expect(repo.addMember("g1", "10.0.0.10")).toBe(false); // additive-only: duplicate is a no-op
        expect(repo.addMember("g1", "10.0.0.11")).toBe(true);

        expect(repo.listGroups()).toEqual([{ id: "g1", name: "Printers", memberIps: ["10.0.0.10", "10.0.0.11"] }]);

        expect(repo.removeMember("g1", "10.0.0.10")).toBe(true);
        expect(repo.removeMember("g1", "10.0.0.10")).toBe(false);
        expect(repo.listGroups()[0].memberIps).toEqual(["10.0.0.11"]);

        expect(repo.removeGroup("g1")).toBe(true);
        expect(repo.removeGroup("g1")).toBe(false);
        expect(repo.listGroups()).toEqual([]);
        expect((db.query("SELECT count(*) AS n FROM device_group_members").get() as { n: number }).n).toBe(0); // cascade
    });

    test("memberships are stored by UUID and follow a device across IP moves", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        const id = devices.idForIp("10.0.0.5");
        expect(id).toBeDefined();

        const groups = new GroupRepo(db);
        groups.createGroup("g1", "NAS");
        expect(groups.addMember("g1", "10.0.0.5")).toBe(true);

        // DHCP moves the device: the membership follows the UUID, not the address.
        expect(devices.moveIp("10.0.0.5", "10.0.0.9")).toBe(true);
        expect(groups.listGroups()[0].memberIps).toEqual(["10.0.0.9"]);
        expect(groups.removeMember("g1", "10.0.0.9")).toBe(true);
        expect(groups.removeMember("g1", "10.0.0.5")).toBe(false); // the old IP is no longer a member
    });

    test("addMember creates a never-scanned placeholder for an unknown IP", () => {
        const db = freshDb();
        const groups = new GroupRepo(db);
        groups.createGroup("g1", "Misc");
        expect(groups.addMember("g1", "10.0.0.77")).toBe(true);

        const record = new DeviceRepo(db).get("10.0.0.77");
        expect(record?.connectionStatus).toBe("never_seen"); // claims nothing it has not observed
        expect(record?.mac).toBeNull();
        expect(record?.firstSeen).toBe(""); // no fabricated scan evidence
    });
});

describe("IdentityRepo / DeviceEventRepo (commit J)", () => {
    test("migration 003 backfills identity observations for pre-existing devices", () => {
        // Apply only 001+002, seed a device, then let 003 run its backfill.
        const dir = tempDir("pw-mig-backfill-");
        const all = readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort();
        for (const file of all.slice(0, 2)) copyFileSync(join(MIGRATIONS_DIR, file), join(dir, file));
        const db = openDatabase(":memory:");
        expect(runMigrations(db, dir)).toBe(2);
        db.query(
            "INSERT INTO devices (id, ip, hostname, mac, category, trusted, reachable, connection_status, internet_access) VALUES ('dev-1', '10.0.0.5', 'host-a', 'AA:BB:CC:DD:EE:FF', 'computer', 0, 1, 'online', 'unknown')",
        ).run();
        expect(runMigrations(db, MIGRATIONS_DIR)).toBe(10); // 003 + 004 + 005 + 006 + 007 + 008 + 009 + 010 + 011 + 012 remain

        const identities = new IdentityRepo(db).listForDevice("dev-1");
        expect(identities.map((i) => [i.kind, i.value])).toEqual([
            ["hostname", "host-a"],
            ["ip", "10.0.0.5"],
            ["mac", "AA:BB:CC:DD:EE:FF"],
        ]);
        expect(identities.every((i) => i.observationSource === "backfill")).toBe(true);
        expect(identities.every((i) => i.firstSeenAt === null)).toBe(true); // the device carried no evidence timestamps
    });

    test("observe is idempotent per (device, kind, value) and refreshes last_seen", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        const id = devices.idForIp("10.0.0.5")!;
        const identities = new IdentityRepo(db);

        expect(identities.observe(id, "mac", "AA:BB:CC:DD:EE:FF", "2026-01-01T00:00:00.000Z", "scan")).toBe(true);
        expect(identities.observe(id, "mac", "AA:BB:CC:DD:EE:FF", "2026-01-02T00:00:00.000Z", "scan")).toBe(false);

        const row = identities.listForDevice(id).find((i) => i.kind === "mac");
        expect(row?.firstSeenAt).toBe("2026-01-01T00:00:00.000Z");
        expect(row?.lastSeenAt).toBe("2026-01-02T00:00:00.000Z");
    });

    test("conflicting observations coexist — the same MAC under two devices is data, not an error", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        devices.insert(device("10.0.0.9"));
        const idA = devices.idForIp("10.0.0.5")!;
        const idB = devices.idForIp("10.0.0.9")!;
        const identities = new IdentityRepo(db);
        expect(identities.observe(idA, "mac", "F2:AA:BB:CC:DD:EE", "2026-01-01T00:00:00.000Z", "scan")).toBe(true);
        expect(identities.observe(idB, "mac", "F2:AA:BB:CC:DD:EE", "2026-01-01T00:00:00.000Z", "scan")).toBe(true);
        expect(identities.listForDevice(idA)).toHaveLength(1);
        expect(identities.listForDevice(idB)).toHaveLength(1);
    });

    test("device events are append-only, newest first, with parsed evidence", () => {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        const id = devices.idForIp("10.0.0.5")!;
        const events = new DeviceEventRepo(db);
        events.append(id, "ip_changed", { from: "10.0.0.5", to: "10.0.0.9" }, "2026-01-01T00:00:00.000Z");
        events.append(id, "mac_changed", { from: "AA", to: "BB" }, "2026-01-02T00:00:00.000Z");

        const listed = events.listForDevice(id);
        expect(listed.map((e) => e.kind)).toEqual(["mac_changed", "ip_changed"]);
        expect(listed[1].evidence).toEqual({ from: "10.0.0.5", to: "10.0.0.9" });
    });
});

describe("AuditRepo", () => {
    test("append returns the entry; readTail is newest-first and respects the limit", () => {
        const db = freshDb();
        const repo = new AuditRepo(db);
        repo.append({ actor: "dashboard", action: "first", detail: "d1", result: "ok" });
        const second = repo.append({ actor: "admin", action: "second", target: { ip: "10.0.0.5", name: "x" }, detail: "d2", result: "error", error: "boom" });

        expect(second.target).toEqual({ ip: "10.0.0.5", name: "x" });
        const tail = repo.readTail(1);
        expect(tail).toHaveLength(1);
        expect(tail[0].action).toBe("second");
        expect(tail[0].error).toBe("boom");

        expect(repo.readTail(10).map((e) => e.action)).toEqual(["second", "first"]);
        expect(repo.count()).toBe(2);
    });
});

describe("ScanRepo", () => {

    test("record stores the sweep and its evidence in one transaction", () => {
        const db = freshDb();
        const repo = new ScanRepo(db);
        const id = repo.record("10.0.0.0/24", "2026-01-01T00:00:00Z", [{ ip: "10.0.0.5", hostname: "a", mac: "aa" }], "engine");
        expect(id).toBeGreaterThan(0);

        const scans = repo.list({ limit: 10 });
        expect(scans).toHaveLength(1);
        expect(scans[0].subnet).toBe("10.0.0.0/24");
        expect(scans[0].devices).toEqual([{ ip: "10.0.0.5", hostname: "a", mac: "aa" }]);
    });

    test("list is newest-first with subnet filter and limit", () => {
        const db = freshDb();
        const repo = new ScanRepo(db);
        repo.record("10.0.0.0/24", "2026-01-01T00:00:00Z", [{ ip: "10.0.0.1" }], "engine");
        repo.record("192.168.1.0/24", "2026-01-02T00:00:00Z", [{ ip: "192.168.1.1" }], "engine");
        repo.record("10.0.0.0/24", "2026-01-03T00:00:00Z", [{ ip: "10.0.0.2" }], "engine");

        expect(repo.list({ limit: 10 }).map((s) => s.subnet)).toEqual(["10.0.0.0/24", "192.168.1.0/24", "10.0.0.0/24"]);
        expect(repo.list({ subnet: "10.0.0.0/24", limit: 10 }).map((s) => s.timestamp)).toEqual(["2026-01-03T00:00:00Z", "2026-01-01T00:00:00Z"]);
        expect(repo.list({ limit: 1 })).toHaveLength(1);
    });

    test("prune keeps the newest N sweeps and cascades device evidence", () => {
        const db = freshDb();
        const repo = new ScanRepo(db);
        for (let i = 0; i < 5; i++) {
            repo.record("10.0.0.0/24", `2026-01-0${i + 1}T00:00:00Z`, [{ ip: `10.0.0.${i + 1}` }], "engine");
        }
        expect(repo.prune(2)).toBe(3);
        const remaining = repo.list({ limit: 10 });
        expect(remaining).toHaveLength(2);
        expect(remaining[0].timestamp).toBe("2026-01-05T00:00:00Z");
        expect((db.query("SELECT count(*) AS n FROM scan_devices").get() as { n: number }).n).toBe(2);
        expect(repo.prune(10)).toBe(0); // under the cap: no-op
    });
});

describe("UserRepo + SessionRepo", () => {
    test("users are unique by username and findable", () => {
        const db = freshDb();
        const users = new UserRepo(db);
        users.create("admin", "$argon2id$fake-hash");
        expect(users.count()).toBe(1);
        expect(users.findByUsername("admin")?.password_hash).toBe("$argon2id$fake-hash");
        expect(users.findByUsername("nobody")).toBeUndefined();
        expect(() => users.create("admin", "other")).toThrow();
    });

    test("sessions validate by hash, revoke, and prune on expiry", () => {
        const db = freshDb();
        const users = new UserRepo(db);
        const sessions = new SessionRepo(db);
        const user = users.create("admin", "hash");

        sessions.create("hash-of-token-1", user.id, Date.now() + 60_000);
        sessions.create("hash-of-token-2", user.id, Date.now() - 1); // already expired
        sessions.create("hash-of-token-3", user.id, Date.now() - 1); // expired, never validated

        expect(sessions.isValid("hash-of-token-1")).toBe(true);
        expect(sessions.isValid("hash-of-token-2")).toBe(false); // lazy cleanup removes it
        expect(sessions.isValid("hash-of-token-3")).toBe(false); // lazy cleanup removes it too

        sessions.revoke("hash-of-token-1");
        expect(sessions.isValid("hash-of-token-1")).toBe(false);

        // Nothing expired remains: both expired rows were cleaned lazily.
        expect(sessions.pruneExpired()).toBe(0);

        // A fresh expired row that no request ever touches is what prune exists for.
        sessions.create("hash-of-token-4", user.id, Date.now() - 1);
        expect(sessions.pruneExpired()).toBe(1);
        expect((db.query("SELECT count(*) AS n FROM sessions").get() as { n: number }).n).toBe(0); // everything cleaned
    });
});

describe("DnsProviderRepo / DnsQueryRepo (commit P)", () => {
    function queryRow(overrides: Partial<DnsQueryInsert> = {}): DnsQueryInsert {
        return {
            provider: "adguard",
            clientIp: "10.0.0.5",
            clientName: null,
            clientDeviceId: null,
            domain: "example.com",
            qtype: "A",
            qclass: "IN",
            responseStatus: "OK",
            reason: "Unfiltered",
            blocked: false,
            answers: ["93.184.216.34"],
            cached: false,
            elapsedMs: 12.5,
            upstream: "https://dns.quad9.net:5053",
            rules: [],
            answerDnssec: "Secure",
            proto: "udp",
            at: "2026-12-13T10:00:00.000Z",
            ...overrides,
        };
    }

    test("provider upsert is idempotent per (kind, base_url) and refreshes the snapshot", () => {
        const db = freshDb();
        const providers = new DnsProviderRepo(db);

        const first = providers.upsert("adguard", "http://10.0.0.1:3000", '{"connected":true}', "2026-12-13T10:00:00.000Z");
        expect(first).toBeGreaterThan(0);
        const second = providers.upsert("adguard", "http://10.0.0.1:3000", '{"connected":false}', "2026-12-13T11:00:00.000Z");
        expect(second).toBe(first); // same instance → same row
        expect((db.query("SELECT count(*) AS n FROM dns_providers").get() as { n: number }).n).toBe(1);

        const row = providers.findByKindAndBaseUrl("adguard", "http://10.0.0.1:3000")!;
        expect(row.status_json).toBe('{"connected":false}');
        expect(row.last_checked_at).toBe("2026-12-13T11:00:00.000Z");

        // A different base URL is a different instance, not an update.
        const other = providers.upsert("adguard", "http://10.0.0.2:3000", null, "2026-12-13T11:00:00.000Z");
        expect(other).not.toBe(first);
        expect(providers.list()).toHaveLength(2);
    });

    test("insertMany round-trips every field and re-inserting is ignored, not duplicated", () => {
        const db = freshDb();
        const queries = new DnsQueryRepo(db);

        expect(queries.insertMany([queryRow()])).toBe(1);
        // Same batch again: the (provider, client_ip, domain, qtype, at) key
        // makes it a no-op — this is what lets ingestion page freely.
        expect(queries.insertMany([queryRow()])).toBe(0);
        expect(queries.count()).toBe(1);

        const [record] = queries.list({ limit: 10 });
        expect(record.clientIp).toBe("10.0.0.5");
        expect(record.domain).toBe("example.com");
        expect(record.qtype).toBe("A");
        expect(record.qclass).toBe("IN");
        expect(record.responseStatus).toBe("OK");
        expect(record.reason).toBe("Unfiltered");
        expect(record.blocked).toBe(false);
        expect(record.answers).toEqual(["93.184.216.34"]);
        expect(record.cached).toBe(false);
        expect(record.elapsedMs).toBe(12.5);
        expect(record.upstream).toBe("https://dns.quad9.net:5053");
        expect(record.rules).toEqual([]);
        expect(record.answerDnssec).toBe("Secure");
        expect(record.proto).toBe("udp");
        expect(record.at).toBe("2026-12-13T10:00:00.000Z");

        // A genuinely different query (different domain) is a new row.
        expect(queries.insertMany([queryRow({ domain: "other.com" })])).toBe(1);
        expect(queries.count()).toBe(2);
    });

    test("the device link is a real FK: orphans rejected, device deletion keeps the row", () => {
        const db = freshDb();
        const queries = new DnsQueryRepo(db);
        expect(() => queries.insertMany([queryRow({ clientDeviceId: "ghost-device" })])).toThrow();

        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        const deviceId = devices.idForIp("10.0.0.5")!;
        expect(queries.insertMany([queryRow({ clientDeviceId: deviceId })])).toBe(1);
        expect(queries.list({ limit: 10 })[0].clientDeviceId).toBe(deviceId);

        // Device gone: the analytics row stays, the link goes NULL.
        db.query("DELETE FROM devices WHERE id = ?").run(deviceId);
        const [row] = queries.list({ limit: 10 });
        expect(row.clientDeviceId).toBeNull();
        expect(row.clientIp).toBe("10.0.0.5"); // the raw observation is kept
    });

    test("pruneBefore deletes only rows strictly older than the cutoff", () => {
        const db = freshDb();
        const queries = new DnsQueryRepo(db);
        queries.insertMany([
            queryRow({ at: "2026-11-01T00:00:00.000Z", domain: "old.com" }),
            queryRow({ at: "2026-12-01T00:00:00.000Z", domain: "mid.com" }),
            queryRow({ at: "2026-12-13T00:00:00.000Z", domain: "new.com" }),
        ]);
        expect(queries.pruneBefore("2026-12-01T00:00:00.000Z")).toBe(1); // strictly older
        expect(queries.count()).toBe(2);
        expect(queries.list({ limit: 10 }).map((r) => r.domain)).toEqual(["new.com", "mid.com"]);
        expect(queries.pruneBefore("2026-12-01T00:00:00.000Z")).toBe(0); // idempotent
    });

    test("list is newest-first, capped, and filterable by ip / device / blocked", () => {
        const db = freshDb();
        const queries = new DnsQueryRepo(db);
        const devices = new DeviceRepo(db);
        devices.insert(device("10.0.0.5"));
        devices.insert(device("10.0.0.6"));
        const idA = devices.idForIp("10.0.0.5")!;
        const idB = devices.idForIp("10.0.0.6")!;

        queries.insertMany([
            queryRow({ clientIp: "10.0.0.5", clientDeviceId: idA, domain: "a.com", at: "2026-12-13T10:00:00.000Z", reason: "FilteredBlackList", blocked: true }),
            queryRow({ clientIp: "10.0.0.6", clientDeviceId: idB, domain: "b.com", at: "2026-12-13T11:00:00.000Z" }),
            queryRow({ clientIp: "10.0.0.5", clientDeviceId: idA, domain: "c.com", at: "2026-12-13T12:00:00.000Z", reason: "Denied", blocked: true }),
        ]);

        expect(queries.list({ limit: 10 }).map((r) => r.domain)).toEqual(["c.com", "b.com", "a.com"]);
        expect(queries.list({ limit: 10, clientIp: "10.0.0.5" }).map((r) => r.domain)).toEqual(["c.com", "a.com"]);
        expect(queries.list({ limit: 10, deviceId: idB }).map((r) => r.domain)).toEqual(["b.com"]);
        expect(queries.list({ limit: 10, blocked: true }).map((r) => r.domain)).toEqual(["c.com", "a.com"]);
        expect(queries.list({ limit: 10, blocked: false }).map((r) => r.domain)).toEqual(["b.com"]);
        expect(queries.list({ limit: 1 }).map((r) => r.domain)).toEqual(["c.com"]);
    });
});

describe("JSON importer", () => {
    function seed(dataDir: string): void {
        writeFileSync(
            join(dataDir, "inventory.json"),
            JSON.stringify({
                overlays: {
                    "10.0.0.5": { name: "Lab Laptop", category: "computer", trusted: true },
                    "10.0.0.6": { name: "Printer" },
                },
                groups: [{ id: "g-print", name: "Office", memberIps: ["10.0.0.6"] }],
            }),
        );
        writeFileSync(
            join(dataDir, "audit.jsonl"),
            [
                JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", actor: "dashboard", action: "login", detail: "session started", result: "ok" }),
                JSON.stringify({ timestamp: "2026-01-02T00:00:00.000Z", actor: "dashboard", action: "block_internet 10.0.0.7", target: { ip: "10.0.0.7" }, detail: "router applied", result: "ok" }),
            ].join("\n") + "\n",
        );
    }

    test("imports overlays, groups and audit entries, preserving originals", () => {
        const dataDir = tempDir("pw-import-");
        seed(dataDir);
        const inventoryBefore = readFileSync(join(dataDir, "inventory.json"), "utf8");
        const auditBefore = readFileSync(join(dataDir, "audit.jsonl"), "utf8");

        const db = freshDb();
        const report = importJsonState(db, dataDir);

        expect(report.imported.sort()).toEqual(["audit.jsonl", "inventory.json"]);
        expect(report.auditLines).toBe(2);
        expect(report.placeholderDevices).toBe(2);

        const devices = new DeviceRepo(db);
        const laptop = devices.get("10.0.0.5");
        expect(laptop?.name).toBe("Lab Laptop");
        expect(laptop?.trusted).toBe(true);
        expect(laptop?.connectionStatus).toBe("never_seen"); // no fabricated scan evidence
        expect(devices.get("10.0.0.6")?.name).toBe("Printer");

        expect(new GroupRepo(db).listGroups()).toEqual([{ id: "g-print", name: "Office", memberIps: ["10.0.0.6"] }]);
        expect(new AuditRepo(db).readTail(10).map((e) => e.action)).toEqual(["block_internet 10.0.0.7", "login"]);

        // Originals are backup material: never modified by the import.
        expect(readFileSync(join(dataDir, "inventory.json"), "utf8")).toBe(inventoryBefore);
        expect(readFileSync(join(dataDir, "audit.jsonl"), "utf8")).toBe(auditBefore);
    });

    test("re-running is a no-op (hash + offset ledgers)", () => {
        const dataDir = tempDir("pw-import-idem-");
        seed(dataDir);
        const db = freshDb();
        importJsonState(db, dataDir);

        const second = importJsonState(db, dataDir);
        expect(second.imported).toEqual([]);
        expect(second.auditLines).toBe(0);
        expect((new DeviceRepo(db)).all().filter((d) => d.ip.startsWith("10.0.0.")).length).toBe(2);
        expect(new AuditRepo(db).count()).toBe(2);
    });

    test("appended audit lines are imported without touching earlier entries", () => {
        const dataDir = tempDir("pw-import-append-");
        seed(dataDir);
        const db = freshDb();
        importJsonState(db, dataDir);

        writeFileSync(
            join(dataDir, "audit.jsonl"),
            readFileSync(join(dataDir, "audit.jsonl"), "utf8") +
                JSON.stringify({ timestamp: "2026-01-03T00:00:00.000Z", actor: "scheduler", action: "schedule_block 10.0.0.8", detail: "queued", result: "ok" }) + "\n",
        );

        const report = importJsonState(db, dataDir);
        expect(report.auditLines).toBe(1);
        const actions = new AuditRepo(db).readTail(10).map((e) => e.action);
        expect(actions).toEqual(["schedule_block 10.0.0.8", "block_internet 10.0.0.7", "login"]);
    });

    test("a corrupt inventory file is skipped, not half-imported", () => {
        const dataDir = tempDir("pw-import-corrupt-");
        writeFileSync(join(dataDir, "inventory.json"), "{not json");
        const db = freshDb();
        const report = importJsonState(db, dataDir);
        expect(report.imported).toEqual([]);
        expect(report.warnings.join(" ")).toContain("corrupt");
        // Ledger untouched → a repaired file will import on the next start.
        expect(new ImportLedger(db).get("inventory.json")).toBeNull();
    });
});
// ---------------------------------------------------------------------------
// DNS policies + sync state (commit Q, migration 007)
// ---------------------------------------------------------------------------

describe("PolicyRepo / DnsSyncStateRepo (commit Q)", () => {
    function seeded(ip = "10.0.0.5"): { db: Database; policies: PolicyRepo; devices: DeviceRepo; groupId: string; deviceId: string } {
        const db = freshDb();
        const devices = new DeviceRepo(db);
        devices.insert(device(ip));
        const groupId = "group-1";
        new GroupRepo(db).createGroup(groupId, "kids");
        return { db, policies: new PolicyRepo(db), devices, groupId, deviceId: devices.idForIp(ip)! };
    }

    const spec = { blockDomains: ["ads.example.com"], allowDomains: ["safe.example.com"] };

    test("create stores the policy, its assignments, history, and bumps the revision", () => {
        const { policies, deviceId, groupId } = seeded();
        expect(policies.currentRevision()).toBe(0);

        const created = policies.create(
            {
                kind: "dns_profile",
                name: "  Kids profile  ",
                spec,
                createdBy: "tester",
                assignments: [
                    { targetType: "device", targetId: deviceId, priority: 5 },
                    { targetType: "group", targetId: groupId, priority: 1, validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z" },
                ],
            },
            "tester",
        );

        expect(created.name).toBe("Kids profile"); // trimmed + capped
        expect(created.spec).toEqual(spec);
        expect(created.createdBy).toBe("tester");
        expect(created.assignments).toHaveLength(2);
        const deviceAssignment = created.assignments.find((a) => a.targetType === "device")!;
        expect(deviceAssignment.priority).toBe(5);
        expect(deviceAssignment.validFrom).toBeNull();

        expect(policies.currentRevision()).toBe(1);
        const history = policies.historyFor(created.id);
        expect(history).toHaveLength(1);
        expect(history[0].action).toBe("created");
        expect(history[0].actor).toBe("tester");
        expect((history[0].diff as { after: { name: string } }).after.name).toBe("Kids profile");
    });

    test("update replaces the assignment set wholesale and records a before/after diff", () => {
        const { policies, deviceId } = seeded("10.0.0.6");
        const created = policies.create({ kind: "dns_profile", name: "p", spec, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "tester");

        const updated = policies.update(created.id, { name: "renamed", assignments: [] }, "tester")!;
        expect(updated.name).toBe("renamed");
        expect(updated.spec).toEqual(spec); // untouched by an assignments-only patch
        expect(updated.assignments).toHaveLength(0);
        expect(policies.currentRevision()).toBe(2);

        const history = policies.historyFor(created.id);
        expect(history.map((h) => h.action)).toEqual(["updated", "created"]); // newest first
        const diff = history[0].diff as { before: { assignments: unknown[] }; after: { assignments: unknown[] } };
        expect(diff.before.assignments).toHaveLength(1);
        expect(diff.after.assignments).toHaveLength(0);
    });

    test("delete cascades assignments but KEEPS the history trail", () => {
        const { db, policies, deviceId } = seeded("10.0.0.7");
        const created = policies.create({ kind: "dns_profile", name: "gone", spec, createdBy: null, assignments: [{ targetType: "device", targetId: deviceId, priority: 0 }] }, "tester");

        expect(policies.remove(created.id, "tester")).toBe(true);
        expect(policies.get(created.id)).toBeUndefined();
        expect((db.query("SELECT count(*) AS n FROM policy_assignments").get() as { n: number }).n).toBe(0);
        // The trail outlives the policy (no FK cascade on policy_history).
        const history = policies.historyFor(created.id);
        expect(history.map((h) => h.action)).toEqual(["deleted", "created"]);
        expect(policies.currentRevision()).toBe(2);
        expect(policies.remove(created.id, "tester")).toBe(false); // idempotent-ish: no second trail
    });

    test("unknown or duplicate assignment targets are rejected without a trace", () => {
        const { db, policies, deviceId } = seeded();
        const before = policies.currentRevision();

        expect(() => policies.create({ kind: "dns_profile", name: "bad", spec, createdBy: null, assignments: [{ targetType: "device", targetId: "no-such-device", priority: 0 }] }, "tester")).toThrow(/not an existing device/);
        expect(() => policies.create({ kind: "dns_profile", name: "bad", spec, createdBy: null, assignments: [{ targetType: "group", targetId: "no-such-group", priority: 0 }] }, "tester")).toThrow(/not an existing group/);
        expect(() =>
            policies.create(
                {
                    kind: "dns_profile",
                    name: "bad",
                    spec,
                    createdBy: null,
                    assignments: [
                        { targetType: "device", targetId: deviceId, priority: 0 },
                        { targetType: "device", targetId: deviceId, priority: 1 },
                    ],
                },
                "tester",
            ),
        ).toThrow(/duplicate assignment/);

        // Transactionality: nothing landed, the counter did not move.
        expect(policies.list()).toHaveLength(0);
        expect(policies.currentRevision()).toBe(before);
    });

    test("an empty policy name is rejected", () => {
        const { policies } = seeded();
        expect(() => policies.create({ kind: "dns_profile", name: "   ", spec, createdBy: null }, "tester")).toThrow(/name is required/);
    });

    test("dns_sync_state upserts the latest outcome and cascades with its provider", () => {
        const db = freshDb();
        const providers = new DnsProviderRepo(db);
        const sync = new DnsSyncStateRepo(db);
        const providerId = providers.upsert("adguard", "http://10.0.0.1:3000", '{"configured":true}', "2026-01-01T00:00:00.000Z");

        expect(sync.get(providerId)).toBeUndefined();
        sync.record({ providerId, policyRevision: 3, lastSyncAt: "2026-01-02T00:00:00.000Z", status: "synced", error: null, appliedRules: ["||a.com^$client='x'"] });
        sync.record({ providerId, policyRevision: 4, lastSyncAt: "2026-01-03T00:00:00.000Z", status: "failed", error: "verification timed out", appliedRules: ["||a.com^$client='x'", "||b.com^$client='x'"] });

        const state = sync.get(providerId)!;
        expect(state.policyRevision).toBe(4);
        expect(state.status).toBe("failed");
        expect(state.error).toBe("verification timed out");
        expect(state.appliedRules).toEqual(["||a.com^$client='x'", "||b.com^$client='x'"]);
        expect((db.query("SELECT count(*) AS n FROM dns_sync_state").get() as { n: number }).n).toBe(1);

        // The registry row is the anchor: removing the instance removes its state.
        db.query("DELETE FROM dns_providers WHERE id = ?").run(providerId);
        expect(sync.get(providerId)).toBeUndefined();
    });

    test("provider ensure() registers without clobbering the status cache", () => {
        const db = freshDb();
        const providers = new DnsProviderRepo(db);
        const withStatus = providers.upsert("adguard", "http://10.0.0.1:3000", '{"reachable":true}', "2026-01-01T00:00:00.000Z");
        expect(providers.ensure("adguard", "http://10.0.0.1:3000")).toBe(withStatus);
        expect(providers.findByKindAndBaseUrl("adguard", "http://10.0.0.1:3000")!.status_json).toBe('{"reachable":true}');

        const fresh = providers.ensure("adguard", "http://10.0.0.9:3000");
        expect(fresh).not.toBe(withStatus);
        expect(providers.findByKindAndBaseUrl("adguard", "http://10.0.0.9:3000")!.status_json).toBeNull();
    });
});
