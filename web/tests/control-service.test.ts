import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import type { ScheduledAction } from "../src/shared/types";
import { AuditLog } from "../src/services/audit-log";
import { ControlService } from "../src/services/control-service";
import { DeviceStore } from "../src/services/device-store";
import { RouterManager } from "../src/services/router-manager";
import { ScheduleStore } from "../src/services/scheduler";
import { HttpError } from "../src/server/routes/http";
import { RouterError } from "../src/router-integrations/types";

const T0 = "2026-01-01T00:00:00.000Z";
const GATEWAY_IP = "192.168.1.1";
const DEVICE_IP = "10.0.0.5";

interface Harness {
    service: ControlService;
    store: DeviceStore;
    audit: AuditLog;
    schedules: ScheduleStore;
    router: RouterManager;
    broadcasts: Array<{ type: string; payload: unknown }>;
}

const dirs: string[] = [];

function harness(overrides?: Partial<ConstructorParameters<typeof ControlService>[0]>): Harness {
    const dir = mkdtempSync(join(tmpdir(), "pw-ctrl-"));
    dirs.push(dir);

    const store = new DeviceStore();
    store.applyScan("10.0.0.0/24", T0, [
        { ip: DEVICE_IP, hostname: null, mac: "11:22:33:44:55:66" },
        { ip: GATEWAY_IP, hostname: "router", mac: null },
    ]);

    const router = new RouterManager(join(dir, "router.json")); // unconfigured on purpose
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const schedules = new ScheduleStore(join(dir, "schedules.json"), async () => {});
    const broadcasts: Array<{ type: string; payload: unknown }> = [];
    const hub = { broadcast(type: "audit" | "control", payload: unknown): void { broadcasts.push({ type, payload }); } };

    const service = new ControlService({
        router,
        store,
        audit,
        hub,
        schedules,
        protectedIps: overrides?.protectedIps ?? new Set<string>(["10.9.9.9"]),
        getGatewayIp: overrides?.getGatewayIp ?? (() => GATEWAY_IP),
    });

    return { service, store, audit, schedules, router, broadcasts };
}

afterAll(() => {
    for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function expectHttpError(error: unknown, status: number): void {
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).status).toBe(status);
}

describe("ControlService guards", () => {
    test("direct control requires explicit confirmation=true", async () => {
        const h = harness();
        for (const confirm of [false, undefined, "yes", 1]) {
            try {
                await h.service.setInternetAccess("admin", DEVICE_IP, "block", confirm);
                throw new Error(`should have rejected confirm=${String(confirm)}`);
            } catch (error) {
                expectHttpError(error, 400);
            }
        }
        // Rejections are still audited — one entry per attempt.
        const entries = h.audit.readTail();
        expect(entries.length).toBe(4);
        expect(entries.every((e) => e.result === "error")).toBe(true);
    });

    test("the gateway can never be blocked or unblocked", async () => {
        const h = harness();
        try { await h.service.setInternetAccess("admin", GATEWAY_IP, "block", true); }
        catch (error) { expectHttpError(error, 409); }
        expect(h.store.get(GATEWAY_IP)?.internetAccess).toBe("unknown");
    });

    test("configured protected IPs are refused too", async () => {
        const h = harness({ protectedIps: new Set(["10.0.0.5"]) });
        try { await h.service.setInternetAccess("admin", DEVICE_IP, "block", true); }
        catch (error) { expectHttpError(error, 409); }
    });

    test("unknown devices are 404 — even with confirmation", async () => {
        const h = harness();
        try { await h.service.setInternetAccess("admin", "172.31.255.9", "block", true); }
        catch (error) { expectHttpError(error, 404); }
    });
});

describe("ControlService execution and evidence", () => {
    test("a successful block marks the device blocked and audits the success", async () => {
        const h = harness();
        // Stand in for a router provider that really applied the rule.
        (h.router as unknown as Record<string, unknown>).blockInternet = async () => {};

        await h.service.setInternetAccess("admin", DEVICE_IP, "block", true);

        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("blocked");
        expect(h.store.get(DEVICE_IP)?.blockReason).toContain("admin");

        const entries = h.audit.readTail();
        expect(entries[0].action).toBe(`block_internet ${DEVICE_IP}`);
        expect(entries[0].result).toBe("ok");
        expect(h.broadcasts.some((b) => b.type === "control" && (b.payload as { ok: boolean }).ok)).toBe(true);
    });

    test("unblocking reports honest 'unknown' state, not a claimed recovery", async () => {
        const h = harness();
        (h.router as unknown as Record<string, unknown>).blockInternet = async () => {};
        await h.service.setInternetAccess("admin", DEVICE_IP, "block", true);

        (h.router as unknown as Record<string, unknown>).unblockInternet = async () => {};
        await h.service.setInternetAccess("admin", DEVICE_IP, "unblock", true);

        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown");
    });

    test("a provider without the capability yields an audited failure, no fake success", async () => {
        const h = harness(); // unconfigured RouterManager → unsupported_operation

        try {
            await h.service.setInternetAccess("admin", DEVICE_IP, "block", true);
            throw new Error("should have been refused by the router layer");
        } catch (error) {
            expect(error).toBeInstanceOf(RouterError);
            expect((error as RouterError).code).toBe("unsupported_operation");
        }

        const entries = h.audit.readTail();
        expect(entries.length).toBe(1);
        expect(entries[0].result).toBe("error");
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown"); // state never changed
    });
});

describe("ControlService scheduling", () => {
    test("rejects past timestamps, bad actions and protected targets", async () => {
        const h = harness();
        try { h.service.schedule("admin", { ip: DEVICE_IP, action: "block", at: new Date(Date.now() - 1000).toISOString() }); }
        catch (error) { expectHttpError(error, 400); }

        try { h.service.schedule("admin", { ip: DEVICE_IP, action: "teleport", at: new Date(Date.now() + 6e5).toISOString() }); }
        catch (error) { expectHttpError(error, 400); }

        try { h.service.schedule("admin", { ip: GATEWAY_IP, action: "block", at: new Date(Date.now() + 6e5).toISOString() }); }
        catch (error) { expectHttpError(error, 409); }
    });

    test("valid schedules land in the queue and are audited", () => {
        const h = harness();
        const item = h.service.schedule("admin", { ip: DEVICE_IP, action: "unblock", at: new Date(Date.now() + 6e5).toISOString() }) as ScheduledAction;

        expect(h.schedules.list().some((s) => s.id === item.id)).toBe(true);
        const entries = h.audit.readTail();
        expect(entries[0].action).toContain("schedule_unblock");
    });

    test("cancelling an unknown schedule is a 404", () => {
        const h = harness();
        try { h.service.cancelSchedule("admin", "missing-id"); }
        catch (error) { expectHttpError(error, 404); }
    });
});
