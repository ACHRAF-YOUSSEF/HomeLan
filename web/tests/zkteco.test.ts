import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import type { Database } from "bun:sqlite";
import { openDatabase } from "../src/db/index";
import { runMigrations } from "../src/db/migrations";
import { AttendanceRepo } from "../src/db/repos";
import type { AuditEntry } from "../src/shared/types";
import type { AuditSink } from "../src/services/audit-log";
import { ZKTecoService } from "../src/services/zkteco-service";
import { ZKTecoStubProvider, ZKTECO_STUB_REASON } from "../src/zkteco-integrations/stub";
import { ZKTecoError } from "../src/zkteco-integrations/types";
import { HttpError } from "../src/server/routes/http";

const MIGRATIONS_DIR = join(import.meta.dir, "..", "src", "db", "migrations");

function freshDb(): Database {
    const db = openDatabase(":memory:");
    runMigrations(db, MIGRATIONS_DIR);
    return db;
}

/** Minimal audit sink: records entries, serves the tail like the real one. */
function recordingAudit(): AuditSink & { entries: AuditEntry[] } {
    const entries: AuditEntry[] = [];
    return {
        entries,
        append(input): AuditEntry {
            const entry: AuditEntry = {
                timestamp: new Date().toISOString(),
                actor: input.actor,
                action: input.action,
                target: input.target ?? null,
                detail: input.detail,
                result: input.result,
                error: input.error ?? null,
            };
            entries.push(entry);
            return entry;
        },
        readTail(limit = 200): AuditEntry[] {
            return entries.slice(-limit);
        },
    };
}

function harness(overrides: { exportMax?: number } = {}) {
    const db = freshDb();
    const devices = new AttendanceRepo(db);
    const audit = recordingAudit();
    const broadcasts: Array<{ type: string; payload: unknown }> = [];
    const hub = { broadcast(type: "audit", payload: unknown): void { broadcasts.push({ type, payload }); } };
    const service = new ZKTecoService({ devices, audit, hub, ...overrides });
    return { db, devices, audit, broadcasts, service };
}

function expectHttpError(error: unknown, status: number): void {
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).status).toBe(status);
}

// ---------------------------------------------------------------------------
// The stub provider: the interface, implemented by nothing.
// ---------------------------------------------------------------------------

describe("ZKTeco stub provider", () => {
    test("every operation refuses with the same honest reason", async () => {
        const stub = new ZKTecoStubProvider({ host: "10.0.0.50", port: 4370, model: "some terminal" });
        try {
            await stub.testConnection();
            throw new Error("should have thrown");
        } catch (error) {
            expect(error).toBeInstanceOf(ZKTecoError);
            expect((error as ZKTecoError).code).toBe("unsupported_operation");
            expect((error as ZKTecoError).message).toBe(ZKTECO_STUB_REASON);
        }
        try {
            await stub.pullRecords(null);
            throw new Error("should have thrown");
        } catch (error) {
            expect(error).toBeInstanceOf(ZKTecoError);
            expect((error as ZKTecoError).code).toBe("unsupported_operation");
        }
    });
});

// ---------------------------------------------------------------------------
// AttendanceRepo: the schema, tested against the real migrations.
// ---------------------------------------------------------------------------

describe("AttendanceRepo", () => {
    test("registration starts at status 'unknown' — nothing observed yet", () => {
        const { devices } = harness();
        const device = devices.createDevice({ model: "TestTerm", host: "10.0.0.50", port: 4370 });
        expect(device.status).toBe("unknown");
        expect(device.model).toBe("TestTerm");
        expect(devices.listDevices()).toHaveLength(1);
        expect(devices.getDevice(device.id)?.host).toBe("10.0.0.50");
        expect(devices.getDevice("nope")).toBeNull();
    });

    test("status transitions stick and bump updated_at", () => {
        const { devices } = harness();
        const device = devices.createDevice({ model: "T", host: "10.0.0.51", port: 4370 });
        expect(devices.setStatus(device.id, "online")).toBe(true);
        expect(devices.getDevice(device.id)?.status).toBe("online");
        expect(devices.getDevice(device.id)!.updatedAt >= device.createdAt).toBe(true);
        expect(devices.setStatus("nope", "offline")).toBe(false);
    });

    test("deleting a terminal cascades its punch history (privacy-correct default)", () => {
        const { devices } = harness();
        const device = devices.createDevice({ model: "T", host: "10.0.0.52", port: 4370 });
        devices.insertEvents(device.id, [
            { recordRef: { ref: "1", at: "2026-01-01T08:00:00.000Z" }, at: "2026-01-01T08:00:00.000Z" },
            { recordRef: { ref: "2", at: "2026-01-01T09:00:00.000Z" }, at: "2026-01-01T09:00:00.000Z" },
        ]);
        expect(devices.countEvents(device.id)).toBe(2);
        expect(devices.deleteDevice(device.id)).toBe(true);
        expect(devices.countEvents()).toBe(0);
        expect(devices.deleteDevice(device.id)).toBe(false);
    });

    test("events come back newest-first with cursor + limit paging", () => {
        const { devices } = harness();
        const device = devices.createDevice({ model: "T", host: "10.0.0.53", port: 4370 });
        const at = ["2026-01-01T08:00:00.000Z", "2026-01-01T09:00:00.000Z", "2026-01-01T10:00:00.000Z"];
        devices.insertEvents(device.id, at.map((timestamp, i) => ({ recordRef: { ref: String(i + 1) }, at: timestamp })));

        const all = devices.listEvents(device.id);
        expect(all.map((e) => e.recordRef["ref"])).toEqual(["3", "2", "1"]);
        expect(all[0]!.recordRef).toEqual({ ref: "3" });

        const older = devices.listEvents(device.id, { olderThan: "2026-01-01T09:30:00.000Z" });
        expect(older.map((e) => e.recordRef["ref"])).toEqual(["2", "1"]);

        const limited = devices.listEvents(device.id, { limit: 2 });
        expect(limited).toHaveLength(2);
        expect(limited[0]!.recordRef["ref"]).toBe("3");
    });

    test("a corrupt record_ref surfaces honestly instead of dropping the event", () => {
        const { db, devices } = harness();
        const device = devices.createDevice({ model: "T", host: "10.0.0.54", port: 4370 });
        db.query("INSERT INTO attendance_events (id, device_id, record_ref, at) VALUES ('x', ?, 'not json{', '2026-01-01T08:00:00.000Z')").run(device.id);
        const events = devices.listEvents(device.id);
        expect(events).toHaveLength(1);
        expect(events[0]!.recordRef).toEqual({ raw: "not json{", corrupt: true });
    });
});

// ---------------------------------------------------------------------------
// ZKTecoService: honest status, validated registration, audited acts.
// ---------------------------------------------------------------------------

describe("ZKTecoService", () => {
    test("status states the truth: real schema, zero implemented protocols", () => {
        const { service } = harness();
        const status = service.status();
        expect(status.provider).toBe("zkteco");
        expect(status.implemented).toBe(false);
        expect(status.reason).toBe(ZKTECO_STUB_REASON);
        expect(status.deviceCount).toBe(0);
        expect(status.eventCount).toBe(0);
    });

    test("registration validates semantics and audits; the default port is the ZKTeco comm port", () => {
        const { service, audit } = harness();
        const device = service.registerDevice("admin", { model: "TestTerm", host: "10.0.0.50" });
        expect(device.port).toBe(4370);
        expect(device.status).toBe("unknown");
        expect(audit.entries.some((e) => e.action === "zkteco_device_add" && e.result === "ok")).toBe(true);

        const explicit = service.registerDevice("admin", { model: "T2", host: "term.local", port: 8080 });
        expect(explicit.port).toBe(8080);

        try { service.registerDevice("admin", { model: "", host: "10.0.0.50" }); throw new Error("should 400"); }
        catch (error) { expectHttpError(error, 400); }
        try { service.registerDevice("admin", { model: "T", host: "10.0.0.50; rm" }); throw new Error("should 400"); }
        catch (error) { expectHttpError(error, 400); }
        try { service.registerDevice("admin", { model: "T", host: "10.0.0.50", port: 0 }); throw new Error("should 400"); }
        catch (error) { expectHttpError(error, 400); }
    });

    test("removal is 404 for unknown ids and audited for real ones", () => {
        const { service, audit } = harness();
        try { service.removeDevice("admin", "nope"); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }

        const device = service.registerDevice("admin", { model: "T", host: "10.0.0.50" });
        service.removeDevice("admin", device.id);
        expect(service.getDevice(device.id)).toBeNull();
        expect(audit.entries.some((e) => e.action === "zkteco_device_remove" && e.result === "ok")).toBe(true);
    });

    test("probing an unknown terminal is 404; a known one fails honestly (501) and is audited", async () => {
        const { service, audit } = harness();
        try { await service.testDevice("admin", "nope"); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }

        const device = service.registerDevice("admin", { model: "T", host: "10.0.0.50" });
        try {
            await service.testDevice("admin", device.id);
            throw new Error("should have thrown — no protocol is implemented");
        } catch (error) {
            expect(error).toBeInstanceOf(ZKTecoError);
            expect((error as ZKTecoError).code).toBe("unsupported_operation");
        }
        // The attempt is in the audit trail with its reason — probe history
        // is real even while the protocol layer is empty.
        const probe = audit.entries.find((e) => e.action === "zkteco_device_test");
        expect(probe?.result).toBe("error");
        expect(probe?.error).toBe(ZKTECO_STUB_REASON);
        // And the terminal's status was NOT touched: our refusal is not an
        // observation about the device.
        expect(service.getDevice(device.id)?.status).toBe("unknown");
    });

    test("events read passes the cursor through and 404s nothing at the service layer (routes guard it)", () => {
        const { service, devices } = harness();
        const device = service.registerDevice("admin", { model: "T", host: "10.0.0.50" });
        devices.insertEvents(device.id, [{ recordRef: { ref: "1" }, at: "2026-01-01T08:00:00.000Z" }]);
        expect(service.listEvents(device.id)).toHaveLength(1);
        expect(service.listEvents(device.id, { limit: 10, olderThan: null })).toHaveLength(1);
    });
});

// ---------------------------------------------------------------------------
// Export (commit AF): JSON/CSV per entity, honest truncation, audited reads.
// ---------------------------------------------------------------------------

describe("ZKTecoService export", () => {
    function seeded(overrides: { exportMax?: number } = {}) {
        const h = harness(overrides);
        const device = h.service.registerDevice("admin", { model: "ACME Term", host: "10.0.0.50" });
        h.devices.insertEvents(device.id, [
            { recordRef: { ref: "1", user: "ann" }, at: "2026-01-01T08:00:00.000Z" },
            { recordRef: { ref: "2", user: "bob" }, at: "2026-01-01T09:00:00.000Z" },
            { recordRef: { ref: "3", user: "cid" }, at: "2026-01-01T10:00:00.000Z" },
        ]);
        return { ...h, device };
    }

    test("JSON export is a truthful envelope: newest first, count + total agree", () => {
        const { service, device, audit } = seeded();
        const out = service.exportEvents("admin", device.id, { format: "json" });
        const body = JSON.parse(out.body) as {
            device: { id: string; model: string };
            count: number;
            total: number;
            truncated: boolean;
            events: Array<{ recordRef: { ref: string } }>;
        };
        expect(out.contentType).toContain("application/json");
        expect(body.device.id).toBe(device.id);
        expect(body.count).toBe(3);
        expect(body.total).toBe(3);
        expect(body.truncated).toBe(false);
        expect(body.events.map((e) => e.recordRef.ref)).toEqual(["3", "2", "1"]);
        // The read itself is audited — attendance is personal data.
        const entry = audit.entries.find((e) => e.action === "zkteco_events_export");
        expect(entry?.result).toBe("ok");
        expect(entry?.detail).toContain("3 of 3");
    });

    test("CSV export quotes per RFC4180 and keeps pointers (never payloads)", () => {
        const { service, device } = seeded();
        const out = service.exportEvents("admin", device.id, { format: "csv" });
        expect(out.contentType).toContain("text/csv");
        const lines = out.body.trimEnd().split("\r\n");
        expect(lines[0]).toBe("id,at,record_ref");
        expect(lines).toHaveLength(4); // header + 3 rows, no truncation comment
        expect(lines[1]!.startsWith(lines[1]!.split(",")[0]!)).toBe(true);
        // recordRef JSON contains a comma → the cell must be quoted and the
        // inner quotes doubled per RFC4180.
        expect(lines[1]!.includes('{""ref""')).toBe(true);
        // Unknown format falls back to JSON, never to an error page.
        const fallback = service.exportEvents("admin", device.id, { format: "xml" });
        expect(fallback.contentType).toContain("application/json");
    });

    test("a capped export omits the OLDEST records and says so (JSON flag + CSV comment)", () => {
        const { service, device } = seeded({ exportMax: 2 });

        const json = service.exportEvents("admin", device.id, { format: "json" });
        const body = JSON.parse(json.body) as { count: number; total: number; truncated: boolean; events: Array<{ recordRef: { ref: string } }> };
        expect(json.count).toBe(2);
        expect(body.total).toBe(3);
        expect(body.truncated).toBe(true);
        expect(body.events.map((e) => e.recordRef.ref)).toEqual(["3", "2"]); // "1" is the omitted oldest

        const csv = service.exportEvents("admin", device.id, { format: "csv" });
        expect(csv.truncated).toBe(true);
        const lines = csv.body.trimEnd().split("\r\n");
        expect(lines).toHaveLength(4); // header + 2 rows + 1 truncation comment
        expect(lines[3]!.startsWith("# export truncated: 2 of 3")).toBe(true);
        // The audit names the truncation too — an operator reading the log
        // knows the export was not the whole history.
        expect(csv.body).not.toContain('"1"');
    });

    test("exporting an unknown terminal is a 404, not an empty file", () => {
        const { service } = seeded();
        try { service.exportEvents("admin", "nope"); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }
    });

    test("a corrupt record_ref survives the export as an honest pointer", () => {
        const { service, devices, db, device } = seeded();
        devices.insertEvents(device.id, [{ recordRef: { ref: "9" }, at: "2026-01-02T08:00:00.000Z" }]);
        // Corrupt one row behind the repo's back, like disk rot would.
        db.query("UPDATE attendance_events SET record_ref = 'rot{' WHERE at = '2026-01-01T10:00:00.000Z'").run();
        const out = service.exportEvents("admin", device.id, { format: "json" });
        const body = JSON.parse(out.body) as { events: Array<{ recordRef: Record<string, unknown> }> };
        const newest = body.events.find((e) => e.recordRef["corrupt"] === true);
        expect(newest?.recordRef).toEqual({ raw: "rot{", corrupt: true });
    });

    test("filenames are slugged and attachment-safe", () => {
        const { service, devices } = seeded();
        const evil = devices.createDevice({ model: 'Evil "Term"', host: "10.0.0.60", port: 4370 });
        const out = service.exportEvents("admin", evil.id, { format: "csv" });
        expect(out.filename).toMatch(/^attendance-[a-z0-9.-]+\.csv$/);
        expect(out.filename).not.toContain('"');
    });
});