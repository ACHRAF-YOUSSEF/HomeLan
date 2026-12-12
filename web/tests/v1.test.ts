import { openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { UserRepo } from "../src/db/repos";

/**
 * Contract tests for the versioned `/api/v1/*` surface:
 *  - the `{ data }` success envelope (and the unchanged `{ error }` shape),
 *  - zod body validation at the boundary (strict: unknown fields rejected),
 *  - RBAC and routing behavior identical to the legacy `/api/*` surface,
 *  - the legacy surface keeps working, unwrapped, during the migration.
 *
 * Runs against a real server process on an ephemeral port with a fresh,
 * pre-seeded data dir (users only — PORTWATCH_ADMIN_PASSWORD is ignored),
 * mirroring the RBAC suite in server.test.ts.
 */

const ADMIN_PASSWORD = "v1-admin-secret";
const OPERATOR_PASSWORD = "v1-operator-secret";
const VIEWER_PASSWORD = "v1-viewer-secret";
const port = 51_000 + Math.floor(Math.random() * 5_000);
const base = `http://127.0.0.1:${port}`;
const dataDir = join(tmpdir(), `pw-v1-${port}`);

let proc: ReturnType<typeof Bun.spawn> | null = null;
let logFile: string;
const tokens: Record<string, string> = {};

async function waitUntilHealthy(timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            if ((await fetch(`${base}/api/health`)).ok) return true;
        } catch { /* not up yet */ }
        await new Promise((r) => setTimeout(r, 150));
    }
    return false;
}

async function v1Login(username: string, password: string): Promise<string> {
    const response = await fetch(`${base}/api/v1/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { data?: { token?: string } };
    const token = body.data?.token;
    expect(typeof token).toBe("string");
    return token as string;
}

beforeAll(async () => {
    rmSync(dataDir, { recursive: true, force: true });

    // Seed the users table directly — no user-management API exists yet.
    const db = openDatabase(join(dataDir, "portwatch.db"));
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const users = new UserRepo(db);
    users.create("admin", await Bun.password.hash(ADMIN_PASSWORD, { algorithm: "argon2id" }), "admin");
    users.create("operator", await Bun.password.hash(OPERATOR_PASSWORD, { algorithm: "argon2id" }), "operator");
    users.create("viewer", await Bun.password.hash(VIEWER_PASSWORD, { algorithm: "argon2id" }), "viewer");
    db.close();

    logFile = join(tmpdir(), `pw-v1-server-${port}-${Date.now()}.log`);
    const fd = openSync(logFile, "w");
    proc = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "server", "main.ts")], {
        env: { ...process.env, PORT: String(port), PORTWATCH_DATA_DIR: dataDir },
        stdout: fd,
        stderr: fd,
    });

    const healthy = await waitUntilHealthy(15_000);
    if (!healthy) {
        throw new Error(`v1 server never became healthy on port ${port}; startup log:\n${readFileSync(logFile, "utf8")}`);
    }

    tokens.admin = await v1Login("admin", ADMIN_PASSWORD);
    tokens.operator = await v1Login("operator", OPERATOR_PASSWORD);
    tokens.viewer = await v1Login("viewer", VIEWER_PASSWORD);
}, 20_000);

afterAll(() => {
    proc?.kill("SIGTERM");
    rmSync(logFile, { force: true });
    rmSync(dataDir, { recursive: true, force: true });
});

const json = (token: string): HeadersInit => ({ Authorization: `Bearer ${token}`, "Content-Type": "application/json" });

describe("v1 success envelope", () => {
    test("login issues a session inside { data }", async () => {
        const response = await fetch(`${base}/api/v1/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "admin", password: ADMIN_PASSWORD }),
        });
        expect(response.status).toBe(200);
        const body = await response.json() as { data: { token: string; username: string; role: string } };
        expect(typeof body.data.token).toBe("string");
        expect(body.data.username).toBe("admin");
        expect(body.data.role).toBe("admin");
    });

    test("authenticated reads return domain payloads under data", async () => {
        const body = await (await fetch(`${base}/api/v1/devices`, { headers: json(tokens.admin) })).json() as { data: { devices: unknown[]; groups: unknown[] } };
        expect(Array.isArray(body.data.devices)).toBe(true);
        expect(Array.isArray(body.data.groups)).toBe(true);
    });

    test("query strings pass through to the underlying route", async () => {
        const body = await (await fetch(`${base}/api/v1/history?limit=5`, { headers: json(tokens.admin) })).json() as { data: { scans: unknown[] } };
        expect(Array.isArray(body.data.scans)).toBe(true);
    });
});

describe("v1 error shape is unchanged", () => {
    test("anonymous callers get 401 { error: { code, message } }", async () => {
        const response = await fetch(`${base}/api/v1/devices`);
        expect(response.status).toBe(401);
        const body = await response.json() as { error: { code: string; message: string } };
        expect(body.error.code).toBe("unauthorized");
        expect(typeof body.error.message).toBe("string");
    });

    test("unknown v1 routes are 404 not_found", async () => {
        const response = await fetch(`${base}/api/v1/nope`, { headers: json(tokens.admin) });
        expect(response.status).toBe(404);
        const body = await response.json() as { error: { code: string } };
        expect(body.error.code).toBe("not_found");
    });
});

describe("v1 body validation (zod)", () => {
    const post = (path: string, body: string, token = tokens.admin) =>
        fetch(`${base}/api/v1${path}`, { method: "POST", headers: json(token), body });

    test("wrong field types are rejected with 400 bad_request", async () => {
        const response = await post("/groups", JSON.stringify({ name: 42 }));
        expect(response.status).toBe(400);
        const body = await response.json() as { error: { code: string; message: string } };
        expect(body.error.code).toBe("bad_request");
        expect(body.error.message).toContain("name");
    });

    test("unknown fields are rejected (strict schemas)", async () => {
        const response = await post("/groups", JSON.stringify({ name: "Legal", typo: true }));
        expect(response.status).toBe(400);
    });

    test("missing required fields are rejected", async () => {
        const response = await post("/groups", JSON.stringify({}));
        expect(response.status).toBe(400);
    });

    test("a malformed JSON body is a clean 400, not a crash", async () => {
        const response = await post("/groups", "{not json");
        expect(response.status).toBe(400);
    });

    test("nested enum fields are validated", async () => {
        const response = await fetch(`${base}/api/v1/control/block`, {
            method: "POST",
            headers: json(tokens.admin),
            body: JSON.stringify({ ip: "10.9.8.7", confirm: "yes" }), // confirm must be boolean
        });
        expect(response.status).toBe(400);
    });
});

describe("v1 RBAC matches the legacy surface", () => {
    test("viewer may read but not mutate", async () => {
        const devices = await fetch(`${base}/api/v1/devices`, { headers: json(tokens.viewer) });
        expect(devices.status).toBe(200);

        const createGroup = await fetch(`${base}/api/v1/groups`, {
            method: "POST",
            headers: json(tokens.viewer),
            body: JSON.stringify({ name: "Nope" }),
        });
        expect(createGroup.status).toBe(403);
        expect(((await createGroup.json()) as { error: { code: string } }).error.code).toBe("forbidden");
    });

    test("operator may create and delete groups through v1", async () => {
        const created = await fetch(`${base}/api/v1/groups`, {
            method: "POST",
            headers: json(tokens.operator),
            body: JSON.stringify({ name: "Ops v1" }),
        });
        expect(created.status).toBe(201);
        const { data: group } = (await created.json()) as { data: { id: string } };

        const del = await fetch(`${base}/api/v1/groups/${group.id}`, { method: "DELETE", headers: json(tokens.operator) });
        expect(del.status).toBe(200);
        expect(((await del.json()) as { data: { ok: boolean } }).data.ok).toBe(true);
    });

    test("router configuration stays admin-only through v1", async () => {
        const save = await fetch(`${base}/api/v1/router`, {
            method: "PUT",
            headers: json(tokens.operator),
            body: JSON.stringify({ provider: "openwrt", baseUrl: "http://127.0.0.1:39996", username: "root", enableFirewallControl: false }),
        });
        expect(save.status).toBe(403);
    });
});

describe("legacy surface keeps working", () => {
    test("/api/devices still answers unwrapped", async () => {
        const body = await (await fetch(`${base}/api/devices`, { headers: json(tokens.admin) })).json() as { devices?: unknown[]; data?: unknown };
        expect(Array.isArray(body.devices)).toBe(true);
        expect(body.data).toBeUndefined();
    });
});