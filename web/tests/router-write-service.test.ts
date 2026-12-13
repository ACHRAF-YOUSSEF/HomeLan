import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import type { RouterDiagnosticsReport } from "../src/shared/types";
import { AuditLog } from "../src/services/audit-log";
import { ControlService } from "../src/services/control-service";
import { DeviceStore } from "../src/services/device-store";
import { RouterWriteService } from "../src/services/router-write-service";
import { ScheduleStore } from "../src/services/scheduler";
import type { RouterManager } from "../src/services/router-manager";
import type { AccessStateSnapshot, ControlTarget } from "../src/router-integrations/types";
import { RouterError } from "../src/router-integrations/types";
import { HttpError } from "../src/server/routes/http";

const T0 = "2026-01-01T00:00:00.000Z";
const GATEWAY_IP = "192.168.1.1";
const DEVICE_IP = "10.0.0.5";
const DEVICE_MAC = "11:22:33:44:55:66";

const dirs: string[] = [];

function diagReport(overrides: Partial<RouterDiagnosticsReport> = {}): RouterDiagnosticsReport {
    return {
        generatedAt: T0,
        providerId: "tplink",
        baseUrl: "http://10.0.0.1",
        authenticated: true,
        checks: [],
        summary: { verified: 6, needsTesting: 1, unsupported: 0, errors: 0 },
        notes: [],
        ...overrides,
    };
}

interface HarnessOptions {
    configured?: boolean;
    firewallControl?: boolean;
    /** undefined = a ready authenticated report; null = no run this session. */
    report?: RouterDiagnosticsReport | null;
    /** The fake provider's read-back availability. */
    readBack?: boolean;
    /** Writes report success but never touch the blacklist (contradiction). */
    lieAboutWrite?: boolean;
    /** When set, blockInternet throws RouterError("unreachable", msg). */
    failBlock?: string;
    entries?: Array<{ mac: string | null; ip: string | null }>;
    tokenTtlMs?: number;
}

function harness(options: HarnessOptions = {}) {
    const dir = mkdtempSync(join(tmpdir(), "pw-write-"));
    dirs.push(dir);

    const store = new DeviceStore();
    store.applyScan("10.0.0.0/24", T0, [
        { ip: DEVICE_IP, hostname: null, mac: DEVICE_MAC },
        { ip: GATEWAY_IP, hostname: "router", mac: null },
    ]);

    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const schedules = new ScheduleStore(join(dir, "schedules.json"), async () => {});
    const broadcasts: Array<{ type: string; payload: unknown }> = [];
    const hub = { broadcast(type: "audit" | "control", payload: unknown): void { broadcasts.push({ type, payload }); } };

    const entries = options.entries ?? [];
    const cfg = {
        configured: options.configured ?? true,
        firewallControl: options.firewallControl ?? true,
    };
    const lie = options.lieAboutWrite ?? false;

    // Stands in for the provider surface the workflow touches; block/unblock
    // mutate the shared entries array so read-back reflects real state.
    const routerFake = {
        get configured(): boolean { return cfg.configured; },
        safeConfig() {
            if (!cfg.configured) return null;
            return { provider: "tplink" as const, baseUrl: "http://10.0.0.1", username: "admin", enableFirewallControl: cfg.firewallControl, hasPassword: true };
        },
        lastDiagnosticsReport(): RouterDiagnosticsReport | null {
            return options.report === undefined ? diagReport() : options.report;
        },
        async readAccessState(): Promise<AccessStateSnapshot> {
            if (!options.readBack) throw new RouterError("unsupported_operation", "no read-back on this provider");
            return { mode: "black", entries: entries.map((e) => ({ ...e })) };
        },
        async blockInternet(target: ControlTarget): Promise<void> {
            if (options.failBlock) throw new RouterError("unreachable", options.failBlock);
            if (!lie) entries.push({ mac: target.mac ?? null, ip: target.ip ?? null });
        },
        async unblockInternet(target: ControlTarget): Promise<void> {
            if (lie) return;
            const index = entries.findIndex((e) =>
                (target.mac && e.mac?.toLowerCase() === target.mac.toLowerCase()) || (target.ip && e.ip === target.ip));
            if (index !== -1) entries.splice(index, 1);
        },
    };

    const control = new ControlService({
        router: routerFake as unknown as RouterManager,
        store,
        audit,
        hub,
        schedules,
        protectedIps: new Set<string>(["10.9.9.9"]),
        getGatewayIp: () => GATEWAY_IP,
    });

    const service = new RouterWriteService({
        router: routerFake,
        control,
        store,
        audit,
        hub,
        protectedIps: new Set<string>(["10.9.9.9"]),
        getGatewayIp: () => GATEWAY_IP,
        ...(options.tokenTtlMs !== undefined ? { tokenTtlMs: options.tokenTtlMs } : {}),
    });

    return { service, store, audit, entries, cfg, broadcasts };
}

afterAll(() => {
    for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function expectHttpError(error: unknown, status: number): void {
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).status).toBe(status);
}

describe("RouterWriteService gate", () => {
    test("ships disabled: every unmet precondition is named", () => {
        const h = harness({ configured: false, report: null });
        const gate = h.service.gateState();
        expect(gate.ready).toBe(false);
        const joined = gate.reasons.join(" | ");
        expect(joined).toContain("no router configured");
        expect(joined).toContain("opt-in");
        expect(joined).toContain("diagnostics");
    });

    test("the write opt-in off blocks readiness even with a verified run", () => {
        const h = harness({ firewallControl: false });
        const gate = h.service.gateState();
        expect(gate.firewallControl).toBe(false);
        expect(gate.diagnosticsVerified).toBe(true);
        expect(gate.ready).toBe(false);
    });

    test("unauthenticated or erroring diagnostics block readiness", () => {
        const unauth = harness({ report: diagReport({ authenticated: false }) });
        expect(unauth.service.gateState().ready).toBe(false);
        const errors = harness({ report: diagReport({ summary: { verified: 3, needsTesting: 0, unsupported: 0, errors: 2 } }) });
        const gate = errors.service.gateState();
        expect(gate.ready).toBe(false);
        expect(gate.reasons.join(" ")).toContain("2 error check");
    });

    test("all preconditions met → ready, with no reasons", () => {
        const h = harness();
        const gate = h.service.gateState();
        expect(gate.ready).toBe(true);
        expect(gate.reasons).toEqual([]);
    });
});

describe("RouterWriteService preview", () => {
    test("rejects unknown devices (404) and protected targets (409)", () => {
        const h = harness();
        try { h.service.preview("admin", { ip: "172.31.255.9", action: "block" }); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }
        try { h.service.preview("admin", { ip: GATEWAY_IP, action: "block" }); throw new Error("should 409"); }
        catch (error) { expectHttpError(error, 409); }
        try { h.service.preview("admin", { ip: "10.9.9.9", action: "block" }); throw new Error("should 409"); }
        catch (error) { expectHttpError(error, 409); }
        try { h.service.preview("admin", { ip: DEVICE_IP, action: "teleport" }); throw new Error("should 400"); }
        catch (error) { expectHttpError(error, 400); }
    });

    test("states the plan, issues a token, audits — and executes nothing", () => {
        const h = harness({ readBack: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        expect(preview.token.length).toBeGreaterThan(0);
        expect(preview.ip).toBe(DEVICE_IP);
        expect(preview.action).toBe("block");
        expect(preview.plannedChange).toContain(DEVICE_IP);
        expect(preview.gate.ready).toBe(true);
        expect(preview.warnings).toEqual([]);
        // Nothing happened: no store change, no router change.
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown");
        expect(h.entries).toHaveLength(0);
        const entry = h.audit.readTail()[0];
        expect(entry.action).toBe(`router_write_preview ${DEVICE_IP} block`);
        expect(entry.result).toBe("ok");
    });
});

describe("RouterWriteService apply", () => {
    test("requires an explicit approval first", async () => {
        const h = harness({ readBack: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        try { await h.service.apply("admin", preview.token); throw new Error("should 409"); }
        catch (error) { expectHttpError(error, 409); }
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown");
    });

    test("refuses while the gate is closed, audits the refusal, token survives", async () => {
        const h = harness({ firewallControl: false, readBack: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        try { await h.service.apply("admin", preview.token); throw new Error("should 409"); }
        catch (error) { expectHttpError(error, 409); }
        expect(h.audit.readTail().some((e) => e.action.startsWith("router_write_apply") && e.result === "error")).toBe(true);
        // The token is not consumed by a gate refusal — fix the gate, apply.
        h.cfg.firewallControl = true;
        const result = await h.service.apply("admin", preview.token);
        expect(result.executed).toBe(true);
    });

    test("happy path: block → executed, verified via read-back, fully audited", async () => {
        const h = harness({ readBack: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        const result = await h.service.apply("admin", preview.token);

        expect(result.executed).toBe(true);
        expect(result.error).toBe(null);
        expect(result.verified).toBe(true);
        expect(result.rollback).toBe("none");
        expect(h.entries.some((e) => e.ip === DEVICE_IP)).toBe(true);
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("blocked");

        const actions = h.audit.readTail().map((e) => e.action);
        expect(actions).toContain(`router_write_preview ${DEVICE_IP} block`);
        expect(actions).toContain(`router_write_approve ${DEVICE_IP} block`);
        expect(actions).toContain(`router_write_apply ${DEVICE_IP} block`);
        expect(actions).toContain(`block_internet ${DEVICE_IP}`); // the control plane's own audit
    });

    test("unblock happy path: entry removed → verified, state stays honestly unknown", async () => {
        const h = harness({ readBack: true, entries: [{ mac: DEVICE_MAC, ip: DEVICE_IP }] });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "unblock" });
        h.service.approve("admin", preview.token);
        const result = await h.service.apply("admin", preview.token);

        expect(result.executed).toBe(true);
        expect(result.verified).toBe(true);
        expect(h.entries.some((e) => e.ip === DEVICE_IP)).toBe(false);
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown"); // no claimed recovery
    });

    test("no read-back → verified null, rollback unavailable, never a claimed success", async () => {
        const h = harness({ readBack: false });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        const result = await h.service.apply("admin", preview.token);

        expect(result.executed).toBe(true);
        expect(result.verified).toBe(null);
        expect(result.verifyDetail).toContain("verification unavailable");
        expect(result.rollback).toBe("unavailable");
        expect(result.rollbackDetail).toContain("cannot confirm");
    });

    test("router contradicting a reported-success write → rollback attempted, ok, audited", async () => {
        const h = harness({ readBack: true, lieAboutWrite: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        const result = await h.service.apply("admin", preview.token);

        expect(result.executed).toBe(true);
        expect(result.verified).toBe(false); // write said yes, read-back says no
        expect(result.rollback).toBe("ok"); // inverse (unblock) applied; read-back consistent
        expect(h.audit.readTail().some((e) => e.action.startsWith(`router_write_rollback ${DEVICE_IP}`))).toBe(true);
    });

    test("a provider refusal is reported honestly, token consumed, state untouched", async () => {
        const h = harness({ readBack: true, failBlock: "router is not answering" });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        const result = await h.service.apply("admin", preview.token);

        expect(result.executed).toBe(false);
        expect(result.error).toContain("not answering");
        expect(result.verified).toBe(null);
        expect(result.verifyDetail).toContain("refused");
        expect(result.rollback).toBe("none"); // nothing applied → nothing to roll back
        expect(h.entries).toHaveLength(0);
        expect(h.store.get(DEVICE_IP)?.internetAccess).toBe("unknown");

        // The token was consumed even though the write failed: no retry
        // without a fresh preview.
        try { await h.service.apply("admin", preview.token); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }
    });

    test("expired tokens are rejected", async () => {
        const h = harness({ readBack: true, tokenTtlMs: 1 });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        await new Promise((resolve) => setTimeout(resolve, 5));
        try { await h.service.apply("admin", preview.token); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }
    });

    test("tokens are single-use", async () => {
        const h = harness({ readBack: true });
        const preview = h.service.preview("admin", { ip: DEVICE_IP, action: "block" });
        h.service.approve("admin", preview.token);
        await h.service.apply("admin", preview.token);
        try { await h.service.apply("admin", preview.token); throw new Error("should 404"); }
        catch (error) { expectHttpError(error, 404); }
    });
});