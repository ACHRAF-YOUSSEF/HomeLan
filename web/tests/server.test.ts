import { mkdtempSync, openSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { UserRepo } from "../src/db/repos";

/**
 * End-to-end checks against real server processes on ephemeral ports.
 *
 * Two instances run here:
 *  - the main suite boots on a *fresh* data dir to exercise first-run
 *    bootstrap (env password seeds the admin account) and the happy-path API;
 *  - the RBAC suite seeds admin/operator/viewer users directly, then proves
 *    role gating, env-password-ignoring, and that sessions survive a restart.
 * Both keep their state under tmpdir so the repo's data/ is never touched.
 */

const ADMIN_PASSWORD = "test-admin-secret";
const port = 30_000 + Math.floor(Math.random() * 20_000);
const base = `http://127.0.0.1:${port}`;
const dataDir = join(tmpdir(), `pw-data-${port}`);

let proc: ReturnType<typeof Bun.spawn> | null = null;
let stdoutFile: string;
let token: string | null = null;

async function waitUntilHealthy(baseUrl: string, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const response = await fetch(`${baseUrl}/api/health`);
            if (response.ok) return true;
        } catch { /* not up yet */ }
        await new Promise((resolve_) => setTimeout(resolve_, 150));
    }
    return false;
}

function spawnServer(onPort: number, onDataDir: string, env: Record<string, string>): { proc: ReturnType<typeof Bun.spawn>; logFile: string } {
    const logFile = join(tmpdir(), `pw-server-${onPort}-${Date.now()}.log`);
    const fd = openSync(logFile, "w");
    // Hermetic env: a deployment .env at the repo root (Bun auto-loads it in
    // the spawned process too) must not leak engine wiring into tests that
    // assert the honest no-engine state. Existing env beats .env, so empty
    // strings neutralise both; config.ts maps empty to null → unconfigured.
    const spawned = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "server", "main.ts")], {
        env: {
            ...process.env,
            HOMELAN_ENGINE_URL: "",
            HOMELAN_ENGINE_TOKEN: "",
            PORT: String(onPort),
            PORTWATCH_DATA_DIR: onDataDir,
            ...env,
        },
        stdout: fd,
        stderr: fd,
    });
    return { proc: spawned, logFile };
}

beforeAll(async () => {
    rmSync(dataDir, { recursive: true, force: true }); // previous runs must not leak state in
    const spawned = spawnServer(port, dataDir, { PORTWATCH_ADMIN_PASSWORD: ADMIN_PASSWORD });
    proc = spawned.proc;
    stdoutFile = spawned.logFile;

    const healthy = await waitUntilHealthy(base, 15_000);
    if (!healthy) {
        const log = readFileSync(stdoutFile, "utf8");
        throw new Error(`server never became healthy on port ${port}; startup log:\n${log}`);
    }
}, 20_000);

afterAll(() => {
    proc?.kill("SIGTERM"); // main.ts traps SIGTERM for a graceful stop
    rmSync(stdoutFile, { force: true });
    rmSync(dataDir, { recursive: true, force: true });
});

describe("HTTP surface", () => {
    test("health is public and reports runtime facts", async () => {
        const health = await (await fetch(`${base}/api/health`)).json() as { ok: boolean; engineConfigured: boolean; watchPhase: string };
        expect(health.ok).toBe(true);
        expect(typeof health.engineConfigured).toBe("boolean");
        expect(["stopped", "running", "paused"]).toContain(health.watchPhase);
    });

    test("protected endpoints reject anonymous callers with 401", async () => {
        const response = await fetch(`${base}/api/devices`);
        expect(response.status).toBe(401);
        const body = await response.json() as { error: { code: string } };
        expect(body.error.code).toBe("unauthorized");
    });

    test("login rejects a wrong password with 401", async () => {
        const response = await fetch(`${base}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: "definitely-wrong" }) });
        expect(response.status).toBe(401);
    });

    test("login rejects an unknown username with 401", async () => {
        const response = await fetch(`${base}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "nobody", password: ADMIN_PASSWORD }) });
        expect(response.status).toBe(401);
    });

    test("login with the configured password issues a bearer token", async () => {
        // Omitted username keeps the original single-password flow: it targets admin.
        const response = await fetch(`${base}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: ADMIN_PASSWORD }) });
        expect(response.status).toBe(200);
        const session = await response.json() as { token: string; expiresAtMs: number; username: string; role: string };
        expect(session.token).toBeTruthy();
        expect(session.expiresAtMs).toBeGreaterThan(Date.now());
        expect(session.username).toBe("admin");
        expect(session.role).toBe("admin");
        token = session.token;
    });

    test("the bearer token unlocks authenticated reads", async () => {
        const headers = { Authorization: `Bearer ${token}` };

        const devices = await (await fetch(`${base}/api/devices`, { headers })).json() as { devices: unknown[]; groups: unknown[] };
        expect(Array.isArray(devices.devices)).toBe(true);
        expect(Array.isArray(devices.groups)).toBe(true);

        const check = await (await fetch(`${base}/api/auth/check`, { headers })).json() as { authenticated: boolean; username: string | null };
        expect(check.authenticated).toBe(true);
        expect(check.username).toBe("admin");

        const router = await (await fetch(`${base}/api/router`, { headers })).json() as { configured: boolean };
        expect(router.configured).toBe(false); // test env has no stored router config

        const audit = await (await fetch(`${base}/api/audit?limit=5`, { headers })).json() as { entries: unknown[] };
        expect(Array.isArray(audit.entries)).toBe(true);

        // History now comes from SQLite (empty on a fresh instance, not an error).
        const history = await (await fetch(`${base}/api/history?limit=5`, { headers })).json() as { scans: unknown[] };
        expect(Array.isArray(history.scans)).toBe(true);
    });

    test("router diagnostics and client sync require authentication", async () => {
        const diag = await fetch(`${base}/api/router/diagnostics`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        expect(diag.status).toBe(401);

        const sync = await fetch(`${base}/api/router/sync-clients`, { method: "POST" });
        expect(sync.status).toBe(401);
    });

    test("router diagnostics and client sync report 409 when no router is configured", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // State-free by design: with no stored config both endpoints must fail
        // cleanly rather than probe or write anything.
        const diag = await fetch(`${base}/api/router/diagnostics`, { method: "POST", headers, body: "{}" });
        expect(diag.status).toBe(409);
        expect(((await diag.json()) as { error: { code: string } }).error.code).toBe("conflict");

        const sync = await fetch(`${base}/api/router/sync-clients`, { method: "POST", headers });
        expect(sync.status).toBe(409);
    });

    test("router credential gaps surface as router_auth_required, not a session kick", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        const save = await fetch(`${base}/api/router`, { method: "PUT", headers, body: JSON.stringify({ provider: "tplink", baseUrl: "http://127.0.0.1:39999", username: "admin", enableFirewallControl: false }) });
        expect(save.status).toBe(200);

        // Authenticated dashboard session + configured router but no stored
        // router password → router-side credential gap. Must NOT be the
        // dashboard's "unauthorized" code (that would log the operator out).
        const sync = await fetch(`${base}/api/router/sync-clients`, { method: "POST", headers });
        expect(sync.status).toBe(401);
        const body = await sync.json() as { error: { code: string; message: string } };
        expect(body.error.code).toBe("router_auth_required");
        expect(body.error.message).toContain("administrator password");

        // The dashboard session is still valid afterwards.
        const check = await (await fetch(`${base}/api/auth/check`, { headers })).json() as { authenticated: boolean };
        expect(check.authenticated).toBe(true);

        // Clean up so later tests stay state-free.
        const del = await fetch(`${base}/api/router`, { method: "DELETE", headers });
        expect(del.status).toBe(200);
    });

    test("dns endpoints report status cleanly, validate config, and clean up", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // Status is always available — even unconfigured it is an honest report.
        const status = await fetch(`${base}/api/v1/dns`, { headers });
        expect(status.status).toBe(200);
        const statusBody = await status.json() as { data: { configured: boolean; config: unknown } };
        expect(statusBody.data.configured).toBe(false);
        expect(statusBody.data.config).toBeNull();

        // Reads fail cleanly when nothing is configured — no probing, no simulation.
        const querylog = await fetch(`${base}/api/v1/dns/querylog`, { headers });
        expect(querylog.status).toBe(409);

        // Coverage is Homelan's own mirror aggregation — it never probes the
        // instance and never 409s: unconfigured with an empty mirror is an
        // honest empty list, and stored history outlives the configuration.
        const coverageEmpty = await fetch(`${base}/api/v1/dns/coverage`, { headers });
        expect(coverageEmpty.status).toBe(200);
        const coverageBody = await coverageEmpty.json() as { data: { coverage: unknown[]; windowHours: number; retentionDays: number } };
        expect(coverageBody.data.coverage).toEqual([]);
        expect(coverageBody.data.windowHours).toBe(24);
        expect(coverageBody.data.retentionDays).toBeGreaterThan(0);

        // Window validation: 1–720 hours, integer only, default 24.
        const badHours = await fetch(`${base}/api/dns/coverage?hours=0`, { headers });
        expect(badHours.status).toBe(400);
        const tooManyHours = await fetch(`${base}/api/dns/coverage?hours=721`, { headers });
        expect(tooManyHours.status).toBe(400);
        const floatHours = await fetch(`${base}/api/dns/coverage?hours=2.5`, { headers });
        expect(floatHours.status).toBe(400);
        const customWindow = await fetch(`${base}/api/dns/coverage?hours=72`, { headers });
        expect((await customWindow.json() as { windowHours: number }).windowHours).toBe(72);

        // Unknown providers are rejected at the zod boundary.
        const bad = await fetch(`${base}/api/v1/dns`, { method: "PUT", headers, body: JSON.stringify({ provider: "pihole", baseUrl: "http://127.0.0.1:39999", username: "admin" }) });
        expect(bad.status).toBe(400);

        // A valid config persists without connecting, and never echoes the password.
        const save = await fetch(`${base}/api/v1/dns`, { method: "PUT", headers, body: JSON.stringify({ provider: "adguard", baseUrl: "http://127.0.0.1:39999", username: "admin", password: "dns-smoke-secret", enableWriteControl: false }) });
        expect(save.status).toBe(200);
        const saveBody = await save.json() as { data: { configured: boolean; config: { hasPassword: boolean } | null } };
        expect(saveBody.data.configured).toBe(true);
        expect(saveBody.data.config?.hasPassword).toBe(true);
        expect(JSON.stringify(saveBody)).not.toContain("dns-smoke-secret");

        // Clean up so later tests stay state-free.
        const del = await fetch(`${base}/api/v1/dns`, { method: "DELETE", headers });
        expect(del.status).toBe(200);
        const after = await fetch(`${base}/api/v1/dns`, { headers });
        const afterBody = await after.json() as { data: { configured: boolean } };
        expect(afterBody.data.configured).toBe(false);
    });

    test("traffic endpoints report honest state without an engine", async () => {
        const headers = { Authorization: `Bearer ${token}` };

        // Status: engine unconfigured is an honest report — never probed,
        // never simulated; the §18 visibility note always travels.
        const status = await fetch(`${base}/api/v1/traffic/status`, { headers });
        expect(status.status).toBe(200);
        const body = await status.json() as {
            data: {
                engineConfigured: boolean;
                capture: unknown;
                captureError: string | null;
                lastKnown: unknown;
                mirror: { running: boolean };
                sources: unknown[];
                flowCount: number;
                retentionDays: number;
                visibilityNote: string;
            };
        };
        expect(body.data.engineConfigured).toBe(false);
        expect(body.data.capture).toBeNull();
        expect(body.data.captureError).toBeNull();
        expect(body.data.lastKnown).toBeNull();
        expect(body.data.sources).toEqual([]);
        expect(body.data.flowCount).toBe(0);
        expect(body.data.mirror.running).toBe(true); // the loop runs; it no-ops honestly
        expect(body.data.retentionDays).toBe(30);
        expect(body.data.visibilityNote).toContain("switched LAN");
        expect(body.data.visibilityNote).toContain("not visible without SPAN");

        // Flows: the mirror's read side never probes the engine — an empty
        // mirror is an honest empty list, not an error and not a simulation.
        const flows = await fetch(`${base}/api/v1/traffic/flows`, { headers });
        expect(flows.status).toBe(200);
        const flowsBody = await flows.json() as { data: { flows: unknown[]; count: number; visibilityNote: string; retentionDays: number } };
        expect(flowsBody.data.flows).toEqual([]);
        expect(flowsBody.data.count).toBe(0);
        expect(flowsBody.data.visibilityNote).toContain("switched LAN");

        // Filter validation: limit bounds and IPv4 shape are checked here.
        const badLimit = await fetch(`${base}/api/traffic/flows?limit=0`, { headers });
        expect(badLimit.status).toBe(400);
        const bigLimit = await fetch(`${base}/api/traffic/flows?limit=5001`, { headers });
        expect(bigLimit.status).toBe(400);
        const badIp = await fetch(`${base}/api/traffic/flows?src_ip=999.1.1.1`, { headers });
        expect(badIp.status).toBe(400);
        const badProto = await fetch(`${base}/api/traffic/flows?proto=not a proto`, { headers });
        expect(badProto.status).toBe(400);

        // Capture control fails honestly while the engine is unconfigured —
        // 503 with the configuration reason, never a fake success.
        const jsonHeaders = { ...headers, "Content-Type": "application/json" };
        const start = await fetch(`${base}/api/v1/traffic/capture/start`, { method: "POST", headers: jsonHeaders, body: "{}" });
        expect(start.status).toBe(503);
        expect(((await start.json()) as { error: { code: string } }).error.code).toBe("engine_unreachable");

        const stop = await fetch(`${base}/api/v1/traffic/capture/stop`, { method: "POST", headers: jsonHeaders, body: "{}" });
        expect(stop.status).toBe(503);

        // The failed attempts are audited as errors — the trail is honest too.
        const audit = await (await fetch(`${base}/api/audit?limit=50`, { headers })).json() as { entries: Array<{ action: string; result: string }> };
        const captureAudits = audit.entries.filter((entry) => entry.action === "traffic_capture_start");
        expect(captureAudits.length).toBeGreaterThanOrEqual(1);
        expect(captureAudits.every((entry) => entry.result === "error")).toBe(true);
    });

    test("the v1 boundary rejects malformed capture-start bodies", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // A non-string interface and an unknown field are both rejected at
        // the zod boundary (strict schema) before the engine is involved.
        const badType = await fetch(`${base}/api/v1/traffic/capture/start`, { method: "POST", headers, body: JSON.stringify({ interface: 42 }) });
        expect(badType.status).toBe(400);
        const unknownField = await fetch(`${base}/api/v1/traffic/capture/start`, { method: "POST", headers, body: JSON.stringify({ nope: true }) });
        expect(unknownField.status).toBe(400);
        const emptyInterface = await fetch(`${base}/api/v1/traffic/capture/start`, { method: "POST", headers, body: JSON.stringify({ interface: "" }) });
        expect(emptyInterface.status).toBe(400);
    });

    test("security endpoints report honest state without an engine", async () => {
        const headers = { Authorization: `Bearer ${token}` };

        // Status: the loop runs (its local sections need no engine);
        // engineConfigured=false means the engine section no-ops — stated
        // plainly, never hidden behind a clean-looking report.
        const status = await fetch(`${base}/api/v1/security/status`, { headers });
        expect(status.status).toBe(200);
        const body = await status.json() as {
            data: {
                loop: { running: boolean; lastRunAt: string | null; raisedTotal: number };
                engineConfigured: boolean;
                visibilityNote: string;
            };
        };
        expect(body.data.loop.running).toBe(true);
        expect(body.data.engineConfigured).toBe(false);
        expect(body.data.visibilityNote).toContain("switched LAN");
        expect(body.data.visibilityNote).toContain("not visible without SPAN");

        // Anomaly feed: unconfigured is an honest empty feed — never probed,
        // never simulated, and the §18 bound on what it could show travels.
        const anomalies = await fetch(`${base}/api/v1/security/anomalies`, { headers });
        expect(anomalies.status).toBe(200);
        const anomBody = await anomalies.json() as {
            data: { configured: boolean; anomalies: unknown[]; count: number; visibilityNote: string };
        };
        expect(anomBody.data.configured).toBe(false);
        expect(anomBody.data.anomalies).toEqual([]);
        expect(anomBody.data.count).toBe(0);
        expect(anomBody.data.visibilityNote).toContain("switched LAN");

        // Manual tick: the real loop over an empty store — honest zeros in
        // every section, the engine section a no-op, audited as ok.
        const scan = await fetch(`${base}/api/v1/security/scan`, { method: "POST", headers });
        expect(scan.status).toBe(200);
        const scanBody = await scan.json() as {
            data: {
                report: {
                    ok: boolean;
                    raised: number;
                    engine: { ok: boolean; fetched: number; raised: number };
                    dns: { ok: boolean; clients: number; findings: number };
                    services: { ok: boolean; checked: number; findings: number };
                };
            };
        };
        expect(scanBody.data.report.ok).toBe(true);
        expect(scanBody.data.report.raised).toBe(0);
        expect(scanBody.data.report.engine.ok).toBe(true); // unconfigured → no-op
        expect(scanBody.data.report.engine.fetched).toBe(0);
        expect(scanBody.data.report.dns.ok).toBe(true);
        expect(scanBody.data.report.dns.clients).toBe(0);
        expect(scanBody.data.report.services.ok).toBe(true);
        expect(scanBody.data.report.services.checked).toBe(0);

        // The tick is audited with what each section actually did.
        const audit = await (await fetch(`${base}/api/audit?limit=100`, { headers })).json() as { entries: Array<{ action: string; result: string; detail: string }> };
        const scans = audit.entries.filter((entry) => entry.action === "security_scan");
        expect(scans.length).toBeGreaterThanOrEqual(1);
        expect(scans[0].result).toBe("ok");
        expect(scans[0].detail).toContain("engine ok=true");
        expect(scans[0].detail).toContain("dns clients=0");
        expect(scans[0].detail).toContain("services checked=0");
    });

    test("announcements round-trip through SQLite and clean up after themselves", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // Post: the record comes back complete (v1 envelope unwrapped by the
        // client in the app; the raw shape is checked here).
        const create = await fetch(`${base}/api/v1/announcements`, {
            method: "POST",
            headers,
            body: JSON.stringify({ title: "Maintenance window", body: "Rebooting the DNS instance Sunday 03:00.", audience: ["all"] }),
        });
        expect(create.status).toBe(201);
        const record = await create.json() as { data: { id: string; title: string; audience: string[]; author: string; expiresAt: string | null } };
        expect(record.data.title).toBe("Maintenance window");
        expect(record.data.audience).toEqual(["all"]);
        expect(record.data.author).toBe("admin");
        expect(record.data.expiresAt).toBeNull();

        // It shows up in the list…
        const list = await (await fetch(`${base}/api/v1/announcements`, { headers })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(list.data.announcements.some((a) => a.id === record.data.id)).toBe(true);

        // …and the semantics the zod schema cannot express are enforced:
        const badAudience = await fetch(`${base}/api/v1/announcements`, { method: "POST", headers, body: JSON.stringify({ title: "x", body: "y", audience: ["everyone"] }) });
        expect(badAudience.status).toBe(400);
        const pastExpiry = await fetch(`${base}/api/v1/announcements`, { method: "POST", headers, body: JSON.stringify({ title: "x", body: "y", expiresAt: "2020-01-01T00:00:00.000Z" }) });
        expect(pastExpiry.status).toBe(400);
        const emptyTitle = await fetch(`${base}/api/v1/announcements`, { method: "POST", headers, body: JSON.stringify({ title: "   ", body: "y" }) });
        expect(emptyTitle.status).toBe(400);
        // The refusals left nothing behind.
        const afterRefusals = await (await fetch(`${base}/api/v1/announcements`, { headers })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(afterRefusals.data.announcements).toHaveLength(list.data.announcements.length);

        // Removal is real, idempotent-checked, and audited both ways.
        const del = await fetch(`${base}/api/v1/announcements/${record.data.id}`, { method: "DELETE", headers });
        expect(del.status).toBe(200);
        const delAgain = await fetch(`${base}/api/v1/announcements/${record.data.id}`, { method: "DELETE", headers });
        expect(delAgain.status).toBe(404);
        const gone = await (await fetch(`${base}/api/v1/announcements`, { headers })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(gone.data.announcements.some((a) => a.id === record.data.id)).toBe(false);

        const audit = await (await fetch(`${base}/api/audit?limit=100`, { headers })).json() as { entries: Array<{ action: string; actor: string; result: string }> };
        expect(audit.entries.some((e) => e.action === "announcement_create" && e.actor === "admin" && e.result === "ok")).toBe(true);
        expect(audit.entries.some((e) => e.action === "announcement_delete" && e.result === "ok")).toBe(true);
    });

    test("office probe fails honestly without an engine, and validates its targets", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // Bad targets are refused before any engine call.
        const badHost = await fetch(`${base}/api/v1/office/probe`, { method: "POST", headers, body: JSON.stringify({ hosts: ["not a host!"] }) });
        expect(badHost.status).toBe(400);
        const tooMany = await fetch(`${base}/api/v1/office/probe`, {
            method: "POST",
            headers,
            body: JSON.stringify({ hosts: Array.from({ length: 33 }, (_, i) => `10.0.${i}.1`) }),
        });
        expect(tooMany.status).toBe(400);

        // With the engine unconfigured (this suite never has one), an
        // explicit probe surfaces the engine's own honest 503 — no fake
        // port data, no wall of per-host zeros that look like observations.
        const probe = await fetch(`${base}/api/v1/office/probe`, { method: "POST", headers, body: JSON.stringify({ hosts: ["10.0.0.5"] }) });
        expect(probe.status).toBe(503);
        const body = await probe.json() as { error: { code: string; message: string } };
        expect(body.error.code).toBe("engine_unreachable");
    });

    test("groups round-trip through SQLite and clean up after themselves", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        const create = await fetch(`${base}/api/groups`, { method: "POST", headers, body: JSON.stringify({ name: "Test Group" }) });
        expect(create.status).toBe(201);
        const group = await create.json() as { id: string; name: string };
        expect(group.name).toBe("Test Group");

        const add = await fetch(`${base}/api/groups/${group.id}/members`, { method: "POST", headers, body: JSON.stringify({ ip: "10.9.8.7" }) });
        expect(add.status).toBe(201);

        const list = await (await fetch(`${base}/api/devices`, { headers })).json() as { groups: Array<{ id: string; memberIps: string[] }> };
        expect(list.groups.find((g) => g.id === group.id)?.memberIps).toEqual(["10.9.8.7"]);

        // Removing the member and the group leaves no trace behind.
        const removeMember = await fetch(`${base}/api/groups/${group.id}/members?ip=10.9.8.7`, { method: "DELETE", headers });
        expect(removeMember.status).toBe(200);
        const del = await fetch(`${base}/api/groups/${group.id}`, { method: "DELETE", headers });
        expect(del.status).toBe(200);
    });

    test("dns policies round-trip through SQLite with honest reports", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

        // Fresh state: no policies, revision 0, no sync state (no instance yet).
        const list = await (await fetch(`${base}/api/dns/policies`, { headers })).json() as {
            policies: unknown[]; revision: number; syncState: unknown;
        };
        expect(list.policies).toEqual([]);
        expect(list.revision).toBe(0);
        expect(list.syncState).toBeNull();

        // Reserved policy kinds are an explicit 501, never a silent no-op.
        const schedule = await fetch(`${base}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ kind: "schedule", name: "bedtime" }) });
        expect(schedule.status).toBe(501);

        // Full AdGuard rule syntax is rejected — bare domains only.
        const syntax = await fetch(`${base}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "bad", spec: { blockDomains: ["||ads.com^"], allowDomains: [] } }) });
        expect(syntax.status).toBe(400);

        // A domain in both lists is a contradiction, rejected.
        const overlap = await fetch(`${base}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "contradiction", spec: { blockDomains: ["ads.com"], allowDomains: ["ads.com"] } }) });
        expect(overlap.status).toBe(400);

        // Valid creation lowercases + dedupes domains and bumps the revision.
        const create = await fetch(`${base}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "Kids block", spec: { blockDomains: ["ADS.example.com", "ads.example.com"], allowDomains: ["safe.ads.example.com"] } }) });
        expect(create.status).toBe(201);
        const policy = await create.json() as { id: string; kind: string; spec: { blockDomains: string[]; allowDomains: string[] } };
        expect(policy.kind).toBe("dns_profile");
        expect(policy.spec.blockDomains).toEqual(["ads.example.com"]);
        expect(policy.spec.allowDomains).toEqual(["safe.ads.example.com"]);

        const afterCreate = await (await fetch(`${base}/api/dns/policies`, { headers })).json() as { policies: unknown[]; revision: number };
        expect(afterCreate.policies).toHaveLength(1);
        expect(afterCreate.revision).toBe(1);

        // Kind is immutable; a partial rename still bumps the revision.
        const kindChange = await fetch(`${base}/api/dns/policies/${policy.id}`, { method: "PUT", headers, body: JSON.stringify({ kind: "restriction" }) });
        expect(kindChange.status).toBe(400);
        const rename = await fetch(`${base}/api/dns/policies/${policy.id}`, { method: "PUT", headers, body: JSON.stringify({ name: "Kids block v2" }) });
        expect(rename.status).toBe(200);
        const afterRename = await (await fetch(`${base}/api/dns/policies`, { headers })).json() as { revision: number };
        expect(afterRename.revision).toBe(2);

        // Preview is DB-only: no assignments yet, so no per-device sets.
        const preview = await (await fetch(`${base}/api/dns/policies/preview`, { headers })).json() as { preview: unknown[] };
        expect(preview.preview).toEqual([]);

        // Sync without a DNS instance is an honest "unconfigured" report —
        // no probing, no simulation, no fake success. ok:false because the
        // instance did not converge; the outcome + error explain why.
        const sync = await (await fetch(`${base}/api/dns/policies/sync`, { method: "POST", headers, body: "{}" })).json() as { outcome: string; ok: boolean; error: string | null };
        expect(sync.outcome).toBe("unconfigured");
        expect(sync.ok).toBe(false);
        expect(sync.error).toBe("no DNS provider is configured");

        // Delete, then 404 — but the history trail survives (policy_history
        // deliberately carries no FK so history outlives a deleted policy).
        const del = await fetch(`${base}/api/dns/policies/${policy.id}`, { method: "DELETE", headers });
        expect(del.status).toBe(200);
        const gone = await fetch(`${base}/api/dns/policies/${policy.id}`, { headers });
        expect(gone.status).toBe(404);
        const history = await (await fetch(`${base}/api/dns/policies/${policy.id}/history`, { headers })).json() as { history: Array<{ action: string }> };
        expect(history.history.length).toBeGreaterThanOrEqual(2);
        expect(history.history.map((entry) => entry.action)).toContain("deleted");
    });

    test("the v1 envelope wraps the dns policies list (routes absent from BODY_SCHEMAS still pass through)", async () => {
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
        // Policy routes are deliberately NOT in v1's zod schema map (the
        // handlers validate manually to keep the 501 semantics); this proves
        // they still dispatch through /api/v1 and get the {data} envelope.
        const response = await fetch(`${base}/api/v1/dns/policies`, { headers });
        expect(response.status).toBe(200);
        const body = await response.json() as { data: { policies: unknown[]; revision: number; syncState: unknown } };
        expect(Array.isArray(body.data.policies)).toBe(true);
        expect(typeof body.data.revision).toBe("number");
        expect("syncState" in body.data).toBe(true);
    });

    test("a non-JSON body is a clean 400, not a crash", async () => {
        const response = await fetch(`${base}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{not json" });
        expect(response.status).toBe(400);
    });

    test("logout revokes the token for later requests", async () => {
        await fetch(`${base}/api/logout`, { method: "POST", headers: { Authorization: `Bearer ${token}` } });
        const check = await (await fetch(`${base}/api/auth/check`, { headers: { Authorization: `Bearer ${token}` } })).json() as { authenticated: boolean };
        expect(check.authenticated).toBe(false);
    });

    test("the SPA shell is served at / and unknown paths fall back to it", async () => {
        const root = await fetch(`${base}/`);
        expect(root.status).toBe(200);
        expect(await root.text()).toContain("PortWatch");

        const deepLink = await fetch(`${base}/devices`); // client-side route, not a file
        expect(deepLink.status).toBe(200);
    });
});

// ---------------------------------------------------------------------------
// RBAC + persistent sessions: a second instance with pre-seeded users.
// ---------------------------------------------------------------------------

const RBAC_ADMIN_PASSWORD = "rbac-admin-secret";
const RBAC_OPERATOR_PASSWORD = "rbac-operator-secret";
const RBAC_VIEWER_PASSWORD = "rbac-viewer-secret";
const ENV_PASSWORD_IGNORED = "env-password-that-must-be-ignored";
const rbacPort = 41_000 + Math.floor(Math.random() * 9_000);
const rbacRestartPort = rbacPort + 1;
const rbacDataDir = join(tmpdir(), `pw-rbac-${rbacPort}`);
const rbacBase = `http://127.0.0.1:${rbacPort}`;

let rbacProc: ReturnType<typeof Bun.spawn> | null = null;
let rbacLog: string;
let adminToken = "";
let operatorToken = "";
let viewerToken = "";

beforeAll(async () => {
    rmSync(rbacDataDir, { recursive: true, force: true });

    // Seed the users table directly — no user-management API exists yet.
    const db = openDatabase(join(rbacDataDir, "portwatch.db"));
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const users = new UserRepo(db);
    users.create("admin", await Bun.password.hash(RBAC_ADMIN_PASSWORD, { algorithm: "argon2id" }), "admin");
    users.create("operator", await Bun.password.hash(RBAC_OPERATOR_PASSWORD, { algorithm: "argon2id" }), "operator");
    users.create("viewer", await Bun.password.hash(RBAC_VIEWER_PASSWORD, { algorithm: "argon2id" }), "viewer");
    db.close();

    const spawned = spawnServer(rbacPort, rbacDataDir, { PORTWATCH_ADMIN_PASSWORD: ENV_PASSWORD_IGNORED });
    rbacProc = spawned.proc;
    rbacLog = spawned.logFile;

    const healthy = await waitUntilHealthy(rbacBase, 15_000);
    if (!healthy) {
        const log = readFileSync(rbacLog, "utf8");
        throw new Error(`RBAC server never became healthy on port ${rbacPort}; startup log:\n${log}`);
    }

    const login = async (username: string, password: string): Promise<string> => {
        const response = await fetch(`${rbacBase}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) });
        expect(response.status).toBe(200);
        return ((await response.json()) as { token: string }).token;
    };
    adminToken = await login("admin", RBAC_ADMIN_PASSWORD);
    operatorToken = await login("operator", RBAC_OPERATOR_PASSWORD);
    viewerToken = await login("viewer", RBAC_VIEWER_PASSWORD);
}, 20_000);

afterAll(() => {
    rbacProc?.kill("SIGTERM");
    rmSync(rbacLog, { force: true });
    rmSync(rbacDataDir, { recursive: true, force: true });
});

describe("RBAC", () => {
    test("an existing user table ignores PORTWATCH_ADMIN_PASSWORD", async () => {
        // The env var seeded nothing (users existed); it must not work as a password.
        const response = await fetch(`${rbacBase}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: ENV_PASSWORD_IGNORED }) });
        expect(response.status).toBe(401);
    });

    test("viewer may read but not mutate", async () => {
        const headers = { Authorization: `Bearer ${viewerToken}`, "Content-Type": "application/json" };

        const devices = await fetch(`${rbacBase}/api/devices`, { headers });
        expect(devices.status).toBe(200);

        const createGroup = await fetch(`${rbacBase}/api/groups`, { method: "POST", headers, body: JSON.stringify({ name: "Nope" }) });
        expect(createGroup.status).toBe(403);
        expect(((await createGroup.json()) as { error: { code: string } }).error.code).toBe("forbidden");

        const block = await fetch(`${rbacBase}/api/control/block`, { method: "POST", headers, body: JSON.stringify({ ip: "10.0.0.99", confirm: true }) });
        expect(block.status).toBe(403);

        // DNS policies are operational writes: viewer is out.
        const policyWrite = await fetch(`${rbacBase}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "Nope", spec: { blockDomains: [], allowDomains: [] } }) });
        expect(policyWrite.status).toBe(403);

        // Coverage is a read of Homelan's own mirror: viewer may see it.
        const coverageRead = await fetch(`${rbacBase}/api/dns/coverage`, { headers });
        expect(coverageRead.status).toBe(200);

        // Traffic mirror reads are viewer-level too; capture control is not.
        const trafficRead = await fetch(`${rbacBase}/api/v1/traffic/flows`, { headers });
        expect(trafficRead.status).toBe(200);
        const trafficStatus = await fetch(`${rbacBase}/api/v1/traffic/status`, { headers });
        expect(trafficStatus.status).toBe(200);
        const captureStart = await fetch(`${rbacBase}/api/v1/traffic/capture/start`, { method: "POST", headers, body: "{}" });
        expect(captureStart.status).toBe(403);

        // Security reads are viewer-level (loop status, anomaly feed); a
        // manual tick is an operational act, like capture control.
        const secStatus = await fetch(`${rbacBase}/api/v1/security/status`, { headers });
        expect(secStatus.status).toBe(200);
        const secAnomalies = await fetch(`${rbacBase}/api/v1/security/anomalies`, { headers });
        expect(secAnomalies.status).toBe(200);
        const secScan = await fetch(`${rbacBase}/api/v1/security/scan`, { method: "POST", headers, body: "{}" });
        expect(secScan.status).toBe(403);

        // The same gate holds through the v1 surface — reads are viewer-level
        // (minRoleFor's GET rule fires first), writes stay operator-level.
        const policyReadV1 = await fetch(`${rbacBase}/api/v1/dns/policies`, { headers });
        expect(policyReadV1.status).toBe(200);
        const policyWriteV1 = await fetch(`${rbacBase}/api/v1/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "Nope", spec: { blockDomains: [], allowDomains: [] } }) });
        expect(policyWriteV1.status).toBe(403);

        // Announcements: reads are viewer-level, but posting/removing is an
        // admin act — a viewer may read the medium, never speak through it.
        const annRead = await fetch(`${rbacBase}/api/v1/announcements`, { headers });
        expect(annRead.status).toBe(200);
        const annPost = await fetch(`${rbacBase}/api/v1/announcements`, { method: "POST", headers, body: JSON.stringify({ title: "x", body: "y" }) });
        expect(annPost.status).toBe(403);
        const annDel = await fetch(`${rbacBase}/api/v1/announcements/whatever`, { method: "DELETE", headers });
        expect(annDel.status).toBe(403);

        // Office probing is operational: a viewer may not start it.
        const officeProbe = await fetch(`${rbacBase}/api/v1/office/probe`, { method: "POST", headers, body: "{}" });
        expect(officeProbe.status).toBe(403);

        // The office inventory read is viewer-level and honest: devices the
        // suite created carry no open-port evidence, so nothing is a
        // resource — an empty list, never a fabricated one.
        const officeRead = await fetch(`${rbacBase}/api/v1/office/resources`, { headers });
        expect(officeRead.status).toBe(200);
        const officeBody = await officeRead.json() as { data: { resources: Array<{ ip: string; officePorts: number[] }> } };
        expect(Array.isArray(officeBody.data.resources)).toBe(true);
        for (const resource of officeBody.data.resources) {
            expect(resource.officePorts.length).toBeGreaterThan(0);
        }

        // The router write path (commit AD) is admin-only end to end: a
        // viewer may read the gate state (no secrets in it) but never stage
        // a change through it.
        const writeGate = await fetch(`${rbacBase}/api/v1/router/writes`, { headers });
        expect(writeGate.status).toBe(200);
        const writePreview = await fetch(`${rbacBase}/api/v1/router/writes/preview`, { method: "POST", headers, body: JSON.stringify({ ip: "10.0.0.99", action: "block" }) });
        expect(writePreview.status).toBe(403);

        // The ZKTeco surface (commit AE): status and device reads are
        // viewer-level, but punch *records* are personal data — operator
        // even to read — and registration is an operational write a viewer
        // may not perform.
        const zkStatus = await fetch(`${rbacBase}/api/v1/zkteco`, { headers });
        expect(zkStatus.status).toBe(200);
        const zkDevices = await fetch(`${rbacBase}/api/v1/zkteco/devices`, { headers });
        expect(zkDevices.status).toBe(200);
        const zkEvents = await fetch(`${rbacBase}/api/v1/zkteco/devices/some-id/events`, { headers });
        expect(zkEvents.status).toBe(403);
        const zkExport = await fetch(`${rbacBase}/api/v1/zkteco/devices/some-id/events/export`, { headers });
        expect(zkExport.status).toBe(403); // export is the same personal data
        const zkRegister = await fetch(`${rbacBase}/api/v1/zkteco/devices`, { method: "POST", headers, body: JSON.stringify({ model: "Nope", host: "10.0.0.99" }) });
        expect(zkRegister.status).toBe(403);
    });

    test("operator may run operational writes but not configure the router", async () => {
        const headers = { Authorization: `Bearer ${operatorToken}`, "Content-Type": "application/json" };

        const createGroup = await fetch(`${rbacBase}/api/groups`, { method: "POST", headers, body: JSON.stringify({ name: "Ops Group" }) });
        expect(createGroup.status).toBe(201);
        const group = await createGroup.json() as { id: string };

        // Clean up so the suite stays tidy.
        const del = await fetch(`${rbacBase}/api/groups/${group.id}`, { method: "DELETE", headers });
        expect(del.status).toBe(200);

        // DNS policies are operator-level (like groups), unlike DNS config.
        const policy = await fetch(`${rbacBase}/api/dns/policies`, { method: "POST", headers, body: JSON.stringify({ name: "Ops policy", spec: { blockDomains: ["ads.example.com"], allowDomains: [] } }) });
        expect(policy.status).toBe(201);
        const policyBody = await policy.json() as { id: string };
        const policyDel = await fetch(`${rbacBase}/api/dns/policies/${policyBody.id}`, { method: "DELETE", headers });
        expect(policyDel.status).toBe(200);

        const save = await fetch(`${rbacBase}/api/router`, { method: "PUT", headers, body: JSON.stringify({ provider: "openwrt", baseUrl: "http://127.0.0.1:39998", username: "root", enableFirewallControl: false }) });
        expect(save.status).toBe(403);
        expect(((await save.json()) as { error: { code: string } }).error.code).toBe("forbidden");

        // Capture control is operator-level: the gate passes and the
        // unconfigured engine fails honestly (503), not 403.
        const captureStart = await fetch(`${rbacBase}/api/v1/traffic/capture/start`, { method: "POST", headers, body: "{}" });
        expect(captureStart.status).toBe(503);
        expect(((await captureStart.json()) as { error: { code: string } }).error.code).toBe("engine_unreachable");

        // A manual security tick is operator-level too: the gate passes and
        // the real loop runs — the engine section no-ops (unconfigured),
        // the local sections report honest zeros, so the tick is ok.
        const secScan = await fetch(`${rbacBase}/api/v1/security/scan`, { method: "POST", headers, body: "{}" });
        expect(secScan.status).toBe(200);
        const secBody = await secScan.json() as { data: { report: { ok: boolean; raised: number } } };
        expect(secBody.data.report.ok).toBe(true);
        expect(secBody.data.report.raised).toBe(0);

        // Announcements are admin-only: an operator may read the medium but
        // not post to it or remove from it.
        const annRead = await fetch(`${rbacBase}/api/v1/announcements`, { headers });
        expect(annRead.status).toBe(200);
        const annPost = await fetch(`${rbacBase}/api/v1/announcements`, { method: "POST", headers, body: JSON.stringify({ title: "x", body: "y" }) });
        expect(annPost.status).toBe(403);
        const annDel = await fetch(`${rbacBase}/api/v1/announcements/whatever`, { method: "DELETE", headers });
        expect(annDel.status).toBe(403);

        // Office probing is operator-level: the gate passes and the
        // unconfigured engine fails honestly (503), not 403. An explicit
        // host keeps this independent of whatever the RBAC data dir knows.
        const officeProbe = await fetch(`${rbacBase}/api/v1/office/probe`, { method: "POST", headers, body: JSON.stringify({ hosts: ["10.9.8.7"] }) });
        expect(officeProbe.status).toBe(503);
        expect(((await officeProbe.json()) as { error: { code: string } }).error.code).toBe("engine_unreachable");

        // The router write path is admin-only even though other router
        // reads are not: an operator may not stage a change through it.
        const writePreview = await fetch(`${rbacBase}/api/v1/router/writes/preview`, { method: "POST", headers, body: JSON.stringify({ ip: "10.0.0.99", action: "block" }) });
        expect(writePreview.status).toBe(403);

        // ZKTeco registration is operator-level (no credentials involved):
        // the register → probe → read → remove flow works end to end, and
        // the probe fails with the honest 501 — no protocol is implemented.
        const zkRegister = await fetch(`${rbacBase}/api/v1/zkteco/devices`, { method: "POST", headers, body: JSON.stringify({ model: "RBAC TestTerm", host: "10.9.8.20" }) });
        expect(zkRegister.status).toBe(201);
        const zkDevice = await zkRegister.json() as { data: { id: string; port: number; status: string } };
        expect(zkDevice.data.port).toBe(4370); // the ZKTeco comm default
        expect(zkDevice.data.status).toBe("unknown");

        const zkTest = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}/test`, { method: "POST", headers });
        expect(zkTest.status).toBe(501);
        expect(((await zkTest.json()) as { error: { code: string } }).error.code).toBe("unsupported_operation");

        const zkEvents = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}/events`, { headers });
        expect(zkEvents.status).toBe(200);
        const zkEventsBody = await zkEvents.json() as { data: { events: unknown[] } };
        expect(zkEventsBody.data.events).toEqual([]);

        // Export is operator-level like the events read (same personal
        // data, different shape): a JSON download by default and CSV on
        // request, both attachment-flagged and cache-free. The JSON body
        // IS the file envelope (device/count/total/truncated/events), not
        // a {data: …} API wrapper — it is the artifact, not an RPC reply.
        const zkExportJson = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}/events/export`, { headers });
        expect(zkExportJson.status).toBe(200);
        expect(zkExportJson.headers.get("content-type")).toContain("application/json");
        expect(zkExportJson.headers.get("content-disposition")).toContain("attachment;");
        expect(zkExportJson.headers.get("cache-control")).toBe("no-store");
        const zkExportBody = await zkExportJson.json() as { count: number; truncated: boolean };
        expect(zkExportBody.count).toBe(0);
        expect(zkExportBody.truncated).toBe(false);

        const zkExportCsv = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}/events/export?format=csv`, { headers });
        expect(zkExportCsv.status).toBe(200);
        expect(zkExportCsv.headers.get("content-type")).toContain("text/csv");
        expect((await zkExportCsv.text()).startsWith("id,at,record_ref")).toBe(true);

        const zkExportBad = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}/events/export?format=xml`, { headers });
        expect(zkExportBad.status).toBe(400);

        const zkRemove = await fetch(`${rbacBase}/api/v1/zkteco/devices/${zkDevice.data.id}`, { method: "DELETE", headers });
        expect(zkRemove.status).toBe(200);
    });

    test("zkteco surface is honest about having no protocol implemented", async () => {
        const adminHeaders = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

        // The status read names the gap: registration schema is real, no
        // protocol is implemented, and the reason says why.
        const status = await fetch(`${rbacBase}/api/v1/zkteco`, { headers: adminHeaders });
        expect(status.status).toBe(200);
        const statusBody = await status.json() as { data: { implemented: boolean; reason: string | null; provider: string } };
        expect(statusBody.data.provider).toBe("zkteco");
        expect(statusBody.data.implemented).toBe(false);
        expect(statusBody.data.reason).toBeTruthy();

        // Unknown terminals are honest 404s — events never pretend to exist
        // for a device that was never registered.
        const events = await fetch(`${rbacBase}/api/v1/zkteco/devices/00000000-0000-0000-0000-000000000000/events`, { headers: adminHeaders });
        expect(events.status).toBe(404);

        // The v1 boundary rejects malformed registration bodies.
        const badBody = await fetch(`${rbacBase}/api/v1/zkteco/devices`, { method: "POST", headers: adminHeaders, body: JSON.stringify({ model: "T", host: "10.0.0.5", port: "eighty" }) });
        expect(badBody.status).toBe(400);
        const unknownField = await fetch(`${rbacBase}/api/v1/zkteco/devices`, { method: "POST", headers: adminHeaders, body: JSON.stringify({ model: "T", host: "10.0.0.5", biometricTemplate: "no" }) });
        expect(unknownField.status).toBe(400);

        // The registration that happened in the operator test above is in
        // the audit trail — attendance acts are audited like every write.
        const audit = await fetch(`${rbacBase}/api/v1/audit?limit=500`, { headers: adminHeaders });
        expect(audit.status).toBe(200);
        const auditBody = await audit.json() as { data: { entries: Array<{ action: string }> } };
        expect(auditBody.data.entries.some((e) => e.action === "zkteco_device_add")).toBe(true);
        expect(auditBody.data.entries.some((e) => e.action === "zkteco_device_remove")).toBe(true);
        // The export the operator ran is in the trail too — reading punch
        // history is an access, and accesses are audited.
        expect(auditBody.data.entries.some((e) => e.action === "zkteco_events_export")).toBe(true);
    });

    test("router write path is admin-only and honest about being disabled", async () => {
        const adminHeaders = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

        // The gate read states honestly that nothing is ready — this suite
        // has no router configured, no opt-in, and no diagnostics run.
        const gate = await fetch(`${rbacBase}/api/v1/router/writes`, { headers: adminHeaders });
        expect(gate.status).toBe(200);
        const gateBody = await gate.json() as { data: { ready: boolean; reasons: string[]; firewallControl: boolean; diagnosticsVerified: boolean } };
        expect(gateBody.data.ready).toBe(false);
        expect(gateBody.data.firewallControl).toBe(false);
        expect(gateBody.data.diagnosticsVerified).toBe(false);
        expect(gateBody.data.reasons.length).toBeGreaterThan(0);

        // An admin preview of an unknown device is an honest 404 — and even
        // for a known device the gate refusal (not a silent success) is the
        // only path to a write while the gate is closed.
        const preview = await fetch(`${rbacBase}/api/v1/router/writes/preview`, { method: "POST", headers: adminHeaders, body: JSON.stringify({ ip: "192.0.2.123", action: "block" }) });
        expect(preview.status).toBe(404);

        // Malformed bodies are rejected at the v1 boundary.
        const badAction = await fetch(`${rbacBase}/api/v1/router/writes/preview`, { method: "POST", headers: adminHeaders, body: JSON.stringify({ ip: "10.0.0.5", action: "teleport" }) });
        expect(badAction.status).toBe(400);
    });

    test("announcement audiences hide targeted notes from other roles", async () => {
        // An admin posts a note addressed to operators only; viewers must
        // never receive it, operators and admins must.
        const adminHeaders = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };
        const create = await fetch(`${rbacBase}/api/v1/announcements`, {
            method: "POST",
            headers: adminHeaders,
            body: JSON.stringify({ title: "Ops-only note", body: "Printer queue drained.", audience: ["operator"] }),
        });
        expect(create.status).toBe(201);
        const { data } = await create.json() as { data: { id: string } };

        const viewerList = await (await fetch(`${rbacBase}/api/v1/announcements`, { headers: { Authorization: `Bearer ${viewerToken}` } })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(viewerList.data.announcements.some((a) => a.id === data.id)).toBe(false);

        const operatorList = await (await fetch(`${rbacBase}/api/v1/announcements`, { headers: { Authorization: `Bearer ${operatorToken}` } })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(operatorList.data.announcements.some((a) => a.id === data.id)).toBe(true);

        // Admins administer the medium: they see every note, whatever the
        // audience. Cleanup keeps the suite tidy.
        const adminList = await (await fetch(`${rbacBase}/api/v1/announcements`, { headers: adminHeaders })).json() as { data: { announcements: Array<{ id: string }> } };
        expect(adminList.data.announcements.some((a) => a.id === data.id)).toBe(true);
        const del = await fetch(`${rbacBase}/api/v1/announcements/${data.id}`, { method: "DELETE", headers: adminHeaders });
        expect(del.status).toBe(200);
    });

    test("admin passes the router role gate (invalid config still rejected as 400)", async () => {
        const headers = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

        // An invalid provider proves the role gate let the request through
        // without writing any router configuration.
        const save = await fetch(`${rbacBase}/api/router`, { method: "PUT", headers, body: JSON.stringify({ provider: "not-a-provider", baseUrl: "http://127.0.0.1:39997", username: "admin", enableFirewallControl: false }) });
        expect(save.status).toBe(400);

        const status = await fetch(`${rbacBase}/api/router`, { headers });
        expect(((await status.json()) as { configured: boolean }).configured).toBe(false);
    });
});

test("blank seed uses a private file and rate limiting follows the TCP peer", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pw-bootstrap-"));
    const onPort = 56000 + Math.floor(Math.random() * 5000);
    const url = `http://127.0.0.1:${onPort}`;
    const server = spawnServer(onPort, dir, { PORTWATCH_ADMIN_PASSWORD: "" });
    try {
        expect(await waitUntilHealthy(url, 15_000)).toBe(true);
        const path = join(dir, "initial-admin-password");
        expect(statSync(path).mode & 0o777).toBe(0o600);
        const seed = readFileSync(path, "utf8").trim();
        expect(seed.length).toBeGreaterThanOrEqual(24);
        expect(readFileSync(server.logFile, "utf8").includes(seed)).toBe(false);
        const login = (password: string, suffix: number) => fetch(`${url}/api/v1/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Forwarded-For": `192.0.2.${suffix}` },
            body: JSON.stringify({ password }),
        });
        expect((await login(seed, 1)).status).toBe(200);
        for (let i = 1; i <= 5; i++) expect((await login("invalid", i)).status).toBe(401);
        expect((await login(seed, 6)).status).toBe(401);
    } finally {
        server.proc.kill("SIGTERM");
        await server.proc.exited;
        rmSync(server.logFile, { force: true });
        rmSync(dir, { recursive: true, force: true });
    }
}, 20000);

describe("persistent sessions", () => {
    test("tokens survive a server restart", async () => {
        // Graceful stop (main.ts traps SIGTERM), then a fresh process over the
        // same database on a new port.
        rbacProc?.kill("SIGTERM");
        await rbacProc!.exited;
        rbacProc = null;

        const spawned = spawnServer(rbacRestartPort, rbacDataDir, { PORTWATCH_ADMIN_PASSWORD: ENV_PASSWORD_IGNORED });
        rbacProc = spawned.proc;
        rbacLog = spawned.logFile;

        const restarted = await waitUntilHealthy(`http://127.0.0.1:${rbacRestartPort}`, 15_000);
        expect(restarted).toBe(true);

        const headers = { Authorization: `Bearer ${adminToken}` };
        const check = await (await fetch(`http://127.0.0.1:${rbacRestartPort}/api/auth/check`, { headers })).json() as { authenticated: boolean; username: string | null };
        expect(check.authenticated).toBe(true);
        expect(check.username).toBe("admin");

        const devices = await fetch(`http://127.0.0.1:${rbacRestartPort}/api/devices`, { headers });
        expect(devices.status).toBe(200);
    }, 30_000);
});
