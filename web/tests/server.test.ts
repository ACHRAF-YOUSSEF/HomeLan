import { openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";

/**
 * End-to-end check against the real server process on an ephemeral port.
 * The suite deliberately stays state-free: it only performs reads and logins
 * (auth is in-memory, so nothing lands in web/data).
 */

const ADMIN_PASSWORD = "test-admin-secret";
const port = 30_000 + Math.floor(Math.random() * 20_000);
const base = `http://127.0.0.1:${port}`;

let proc: ReturnType<typeof Bun.spawn> | null = null;
let stdoutFile: string;
let token: string | null = null;

async function waitUntilHealthy(timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const response = await fetch(`${base}/api/health`);
            if (response.ok) return true;
        } catch { /* not up yet */ }
        await new Promise((resolve_) => setTimeout(resolve_, 150));
    }
    return false;
}

beforeAll(async () => {
    stdoutFile = join(tmpdir(), `pw-server-${port}.log`);
    const fd = openSync(stdoutFile, "w");
    proc = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "server", "main.ts")], {
        env: { ...process.env, PORT: String(port), PORTWATCH_ADMIN_PASSWORD: ADMIN_PASSWORD, PORTWATCH_HISTORY: join(tmpdir(), `pw-history-${port}.json`), PORTWATCH_DATA_DIR: join(tmpdir(), `pw-data-${port}`) },
        stdout: fd,
        stderr: fd,
    });

    const healthy = await waitUntilHealthy(15_000);
    if (!healthy) {
        const log = readFileSync(stdoutFile, "utf8");
        throw new Error(`server never became healthy on port ${port}; startup log:\n${log}`);
    }
}, 20_000);

afterAll(() => {
    proc?.kill("SIGTERM"); // main.ts traps SIGTERM for a graceful stop
    rmSync(stdoutFile, { force: true });
});

describe("HTTP surface", () => {
    test("health is public and reports runtime facts", async () => {
        const health = await (await fetch(`${base}/api/health`)).json() as { ok: boolean; rustBin: string };
        expect(health.ok).toBe(true);
        expect(health.rustBin).toBeTruthy();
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

    test("login with the configured password issues a bearer token", async () => {
        const response = await fetch(`${base}/api/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: ADMIN_PASSWORD }) });
        expect(response.status).toBe(200);
        const session = await response.json() as { token: string; expiresAtMs: number };
        expect(session.token).toBeTruthy();
        expect(session.expiresAtMs).toBeGreaterThan(Date.now());
        token = session.token;
    });

    test("the bearer token unlocks authenticated reads", async () => {
        const headers = { Authorization: `Bearer ${token}` };

        const devices = await (await fetch(`${base}/api/devices`, { headers })).json() as { devices: unknown[]; groups: unknown[] };
        expect(Array.isArray(devices.devices)).toBe(true);
        expect(Array.isArray(devices.groups)).toBe(true);

        const check = await (await fetch(`${base}/api/auth/check`, { headers })).json() as { authenticated: boolean };
        expect(check.authenticated).toBe(true);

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