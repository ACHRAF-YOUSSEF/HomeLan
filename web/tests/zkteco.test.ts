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

function harness() {
    const db = freshDb();
    const devices = new AttendanceRepo(db);
    const audit = recordingAudit();
    const broadcasts: Array<{ type: string; payload: unknown }> = [];
    const hub = { broadcast(type: "audit", payload: unknown): void { broadcasts.push({ type, payload }); } };
    const service = new ZKTecoService({ devices, audit, hub });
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