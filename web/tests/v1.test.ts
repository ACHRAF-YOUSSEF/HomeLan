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

/**
 * A device with identity observations + history, seeded into the DB before
 * server start so the running server hydrates it into memory — the identity
 * endpoint reads the registry, not SQLite directly. Used by the commit-N
 * suite below.
 */
const IDENTITY_IP = "10.9.8.7";
const IDENTITY_UUID = "a1b2c3d4-0000-4000-8000-000000000007";
const IDENTITY_MAC = "B8:27:EB:00:11:22:33";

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

    // One contested device with identity observations + history (commit N).
    db.query(
        `INSERT INTO devices (id, ip, hostname, mac, vendor, mac_local, identity_ambiguous, name, category, trusted,
            first_seen_at, last_seen_at, reachable, connection_status, internet_access)
         VALUES (?, ?, 'seedhost', ?, 'Raspberry Pi', 0, 1, 'Seed NAS', 'nas', 0,
            '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z', 1, 'online', 'unknown')`,
    ).run(IDENTITY_UUID, IDENTITY_IP, IDENTITY_MAC);
    for (const [kind, value] of [["ip", IDENTITY_IP], ["mac", IDENTITY_MAC], ["hostname", "seedhost"]] as const) {
        db.query(
            `INSERT INTO device_identities (device_id, kind, value, first_seen_at, last_seen_at, observation_source)
             VALUES (?, ?, ?, '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z', 'scan')`,
        ).run(IDENTITY_UUID, kind, value);
    }
    db.query(
        `INSERT INTO device_events (device_id, kind, evidence, at)
         VALUES (?, 'ambiguity_detected', ?, '2026-01-02T00:00:00.000Z')`,
    ).run(IDENTITY_UUID, JSON.stringify({ mac: IDENTITY_MAC, reason: "mac_observed_at_two_ips_in_one_sweep", peerIp: "10.9.8.8" }));
    db.close();

    logFile = join(tmpdir(), `pw-v1-server-${port}-${Date.now()}.log`);
    const fd = openSync(logFile, "w");
    // Hermetic env: neutralise any deployment .env engine wiring (the spawned
    // process auto-loads it; existing env beats .env, empty → unconfigured).
    proc = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "server", "main.ts")], {
        env: {
            ...process.env,
            HOMELAN_ENGINE_URL: "",
            HOMELAN_ENGINE_TOKEN: "",
            PORT: String(port),
            PORTWATCH_DATA_DIR: dataDir,
        },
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

describe("service seeds (commit L)", () => {
    test("GET /api/v1/services returns the seeded labels under data", async () => {
        const response = await fetch(`${base}/api/v1/services`, { headers: json(tokens.viewer) });
        expect(response.status).toBe(200); // reads are viewer-level
        const body = await response.json() as { data: { services: Array<{ port: number; protocol: string; name: string }> } };
        expect(Array.isArray(body.data.services)).toBe(true);
        const find = (port: number, protocol: string) => body.data.services.find((s) => s.port === port && s.protocol === protocol);
        expect(find(22, "tcp")?.name).toBe("ssh");
        expect(find(443, "tcp")?.name).toBe("https");
        expect(find(5353, "udp")?.name).toBe("mdns");
    });

    test("anonymous callers get 401", async () => {
        const response = await fetch(`${base}/api/v1/services`);
        expect(response.status).toBe(401);
    });

    test("the legacy /api/services surface answers unwrapped", async () => {
        const response = await fetch(`${base}/api/services`, { headers: json(tokens.admin) });
        expect(response.status).toBe(200);
        const body = await response.json() as { services: unknown[] };
        expect(Array.isArray(body.services)).toBe(true);
    });

    test("v1 accepts the widened category vocabulary and still rejects nonsense", async () => {
        // No device exists at 10.0.0.1 in this suite: a 404 proves zod let
        // the category through; a 400 would mean the enum still rejects it.
        const accepted = await fetch(`${base}/api/v1/devices/10.0.0.1`, {
            method: "PATCH",
            headers: json(tokens.operator),
            body: JSON.stringify({ category: "nas" }),
        });
        expect(accepted.status).toBe(404);

        const rejected = await fetch(`${base}/api/v1/devices/10.0.0.1`, {
            method: "PATCH",
            headers: json(tokens.operator),
            body: JSON.stringify({ category: "drone" }),
        });
        expect(rejected.status).toBe(400);
    });
});

describe("alerts (commit M)", () => {
    /**
     * Seeds one device + one open alert straight into the shared SQLite
     * file (WAL + busy timeout make this safe against the running server).
     * The raise path needs the Rust engine, which is not part of this
     * suite — the HTTP surface under test only reads and dismisses.
     * Each call needs a unique tag: devices.id/ip and alerts'
     * (kind, device_id) are both unique.
     */
    let alertSeedCounter = 0;
    function seedOpenAlert(): { id: number; ip: string } {
        alertSeedCounter += 1;
        const tag = `seed-${alertSeedCounter}`;
        const ip = `10.7.7.${alertSeedCounter}`;
        const db = openDatabase(join(dataDir, "portwatch.db"));
        try {
            db.query(
                `INSERT INTO devices (id, ip, hostname, category, trusted, reachable, connection_status, internet_access)
                 VALUES (?, ?, NULL, 'unknown', 0, 0, 'never_seen', 'unknown')`,
            ).run(`dev-alert-${tag}`, ip);
            const result = db.query(
                `INSERT INTO alerts (kind, device_id, target_label, message, detector, status, created_at)
                 VALUES ('unknown_device', ?, ?, ?, 'discovery', 'open', '2026-01-01T00:00:00.000Z')`,
            ).run(`dev-alert-${tag}`, ip, `Discovered ${ip} — no category or trust assignment yet`);
            return { id: Number(result.lastInsertRowid), ip };
        } finally {
            db.close();
        }
    }

    test("GET /api/v1/alerts lists alerts under data; reads are viewer-level", async () => {
        const seeded = seedOpenAlert();
        const response = await fetch(`${base}/api/v1/alerts`, { headers: json(tokens.viewer) });
        expect(response.status).toBe(200);
        const body = await response.json() as { data: { alerts: Array<{ id: number; kind: string; deviceIp: string; status: string; message: string }> } };
        const found = body.data.alerts.find((a) => a.id === seeded.id);
        expect(found?.kind).toBe("unknown_device");
        expect(found?.deviceIp).toBe(seeded.ip); // resolved by join, never stale
        expect(found?.status).toBe("open");
        expect(found?.message).toContain(seeded.ip);
    });

    test("anonymous callers get 401", async () => {
        const response = await fetch(`${base}/api/v1/alerts`);
        expect(response.status).toBe(401);
    });

    test("viewer dismissal is 403 — dismissing is an operational act", async () => {
        const seeded = seedOpenAlert();
        const response = await fetch(`${base}/api/v1/alerts/${seeded.id}/dismiss`, { method: "POST", headers: json(tokens.viewer) });
        expect(response.status).toBe(403);
        expect(((await response.json()) as { error: { code: string } }).error.code).toBe("forbidden");
    });

    test("operator dismissal flips status and is idempotent", async () => {
        const seeded = seedOpenAlert();

        const first = await fetch(`${base}/api/v1/alerts/${seeded.id}/dismiss`, { method: "POST", headers: json(tokens.operator) });
        expect(first.status).toBe(200);
        const body = await first.json() as { data: { status: string; dismissedAt: string | null } };
        expect(body.data.status).toBe("dismissed");
        expect(body.data.dismissedAt).not.toBeNull();

        // Re-dismiss: the same record comes back, unchanged — no error, no
        // second timestamp. Clients never have to race the state.
        const second = await fetch(`${base}/api/v1/alerts/${seeded.id}/dismiss`, { method: "POST", headers: json(tokens.operator) });
        expect(second.status).toBe(200);
        const again = await second.json() as { data: { status: string; dismissedAt: string | null } };
        expect(again.data.status).toBe("dismissed");
        expect(again.data.dismissedAt).toBe(body.data.dismissedAt);
    });

    test("an unknown alert id is 404; a malformed id is 400", async () => {
        const missing = await fetch(`${base}/api/v1/alerts/999999/dismiss`, { method: "POST", headers: json(tokens.operator) });
        expect(missing.status).toBe(404);
        expect(((await missing.json()) as { error: { code: string } }).error.code).toBe("not_found");

        const malformed = await fetch(`${base}/api/v1/alerts/abc/dismiss`, { method: "POST", headers: json(tokens.operator) });
        expect(malformed.status).toBe(400);
        expect(((await malformed.json()) as { error: { code: string } }).error.code).toBe("bad_request");
    });

    test("ack flips an open alert to acknowledged; viewer is 403 (commit W)", async () => {
        const seeded = seedOpenAlert();

        const viewer = await fetch(`${base}/api/v1/alerts/${seeded.id}/ack`, { method: "POST", headers: json(tokens.viewer) });
        expect(viewer.status).toBe(403); // acknowledging is an operational act, like dismissing

        const ack = await fetch(`${base}/api/v1/alerts/${seeded.id}/ack`, { method: "POST", headers: json(tokens.operator) });
        expect(ack.status).toBe(200);
        const body = await ack.json() as { data: { status: string; acknowledgedAt: string | null } };
        expect(body.data.status).toBe("acknowledged");
        expect(body.data.acknowledgedAt).not.toBeNull();

        // Re-acknowledge: same record back, unchanged — no race to win.
        const again = await fetch(`${base}/api/v1/alerts/${seeded.id}/ack`, { method: "POST", headers: json(tokens.operator) });
        expect(again.status).toBe(200);
        const second = await again.json() as { data: { status: string; acknowledgedAt: string | null } };
        expect(second.data.acknowledgedAt).toBe(body.data.acknowledgedAt);
    });

    test("the legacy /api/alerts surface answers unwrapped", async () => {
        const response = await fetch(`${base}/api/alerts`, { headers: json(tokens.admin) });
        expect(response.status).toBe(200);
        const body = await response.json() as { alerts?: unknown[]; data?: unknown };
        expect(Array.isArray(body.alerts)).toBe(true);
        expect(body.data).toBeUndefined();
    });
});

describe("device identity detail (commit N)", () => {
    // The device behind these tests is seeded in beforeAll, before server
    // start, so the running server hydrates it into memory (the endpoint
    // reads the registry, not SQLite directly).

    test("GET /api/v1/devices/:ip/identity returns record + UUID + observations + history", async () => {
        const response = await fetch(`${base}/api/v1/devices/${IDENTITY_IP}/identity`, { headers: json(tokens.viewer) });
        expect(response.status).toBe(200); // reads are viewer-level
        const body = await response.json() as {
            data: {
                device: { ip: string; identityAmbiguous: boolean };
                deviceId: string;
                identities: Array<{ kind: string; value: string; observationSource: string }>;
                events: Array<{ kind: string; deviceId: string; evidence: Record<string, unknown> }>;
            };
        };
        expect(body.data.device.ip).toBe(IDENTITY_IP);
        expect(body.data.device.identityAmbiguous).toBe(true); // the seeded contest
        expect(body.data.deviceId).toBe(IDENTITY_UUID);
        expect(body.data.identities.map((o) => o.value)).toContain(IDENTITY_IP);
        expect(body.data.identities.some((o) => o.kind === "mac" && o.value === IDENTITY_MAC)).toBe(true);
        expect(body.data.identities.every((o) => o.observationSource === "scan")).toBe(true);
        expect(body.data.events).toHaveLength(1);
        expect(body.data.events[0].kind).toBe("ambiguity_detected");
        expect(body.data.events[0].deviceId).toBe(IDENTITY_UUID);
        expect(body.data.events[0].evidence.peerIp).toBe("10.9.8.8");
    });

    test("unknown device is 404 with the unchanged error envelope", async () => {
        const response = await fetch(`${base}/api/v1/devices/10.9.8.9/identity`, { headers: json(tokens.viewer) });
        expect(response.status).toBe(404);
        expect(((await response.json()) as { error: { code: string } }).error.code).toBe("not_found");
    });

    test("anonymous callers get 401", async () => {
        const response = await fetch(`${base}/api/v1/devices/${IDENTITY_IP}/identity`);
        expect(response.status).toBe(401);
    });

    test("the legacy surface answers the same payload unwrapped", async () => {
        const response = await fetch(`${base}/api/devices/${IDENTITY_IP}/identity`, { headers: json(tokens.admin) });
        expect(response.status).toBe(200);
        const body = await response.json() as { deviceId: string };
        expect(body.deviceId).toBe(IDENTITY_UUID);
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

describe("dashboard DNS policy requests", () => {
    test("malformed path encodings return a client error", async () => {
        for (const address of ["%zz", "%3999.0.0.1"]) {
            expect((await fetch(`${base}/api/v1/devices/${address}`, { headers: json(tokens.viewer) })).status).toBe(400);
        }
    });

    test("strict create, assignment, update and deletion through v1", async () => {
        const url = `${base}/api/v1/dns/policies`;
        const headers = json(tokens.operator);
        const draft = {
            name: "QA policy",
            spec: { blockDomains: ["blocked.test"], allowDomains: ["allowed.test"] },
            assignments: [{ targetType: "device", targetId: IDENTITY_UUID }],
        };
        const method = "POST";
        expect((await fetch(url, { method, headers, body: JSON.stringify({ ...draft, unknown: 1 }) })).status).toBe(400);
        const body = JSON.stringify(draft);
        expect((await fetch(url, { method, headers: json(tokens.viewer), body })).status).toBe(403);
        const created = await fetch(url, { method, headers, body });
        expect(created.status).toBe(201);
        const { data } = await created.json() as { data: { id: string; assignments: { targetId: string }[] } };
        expect(data.assignments[0].targetId).toBe(IDENTITY_UUID);
        const item = `${url}/${data.id}`;
        const updated = await fetch(item, { method: "PUT", headers, body: JSON.stringify({ name: "Updated" }) });
        expect(updated.status).toBe(200);
        expect((await updated.json() as { data: { name: string } }).data.name).toBe("Updated");
        expect((await fetch(item, { method: "DELETE", headers })).status).toBe(200);
    });
});

describe("legacy surface keeps working", () => {
    test("/api/devices still answers unwrapped", async () => {
        const body = await (await fetch(`${base}/api/devices`, { headers: json(tokens.admin) })).json() as { devices?: unknown[]; data?: unknown };
        expect(Array.isArray(body.devices)).toBe(true);
        expect(body.data).toBeUndefined();
    });
});

describe("live updates over WebSocket (/api/v1/ws)", () => {
    const wsBase = base.replace("http", "ws");

    function openSocket(token: string): Promise<WebSocket> {
        return new Promise((resolve, reject) => {
            const ws = new WebSocket(`${wsBase}/api/v1/ws?token=${encodeURIComponent(token)}`);
            const timer = setTimeout(() => { ws.close(); reject(new Error("ws open timed out")); }, 5_000);
            ws.onopen = () => { clearTimeout(timer); resolve(ws); };
            ws.onclose = () => { clearTimeout(timer); reject(new Error("ws closed before open")); };
        });
    }

    test("logout closes sockets for the revoked session", async () => {
        const token = await v1Login("viewer", VIEWER_PASSWORD);
        const socket = await openSocket(token);
        const closed = new Promise<number>((resolve) => { socket.onclose = (event) => resolve(event.code); });
        const response = await fetch(`${base}/api/v1/logout`, { method: "POST", headers: json(token) });
        expect(response.status).toBe(200);
        expect(await closed).toBe(1008);
    });

    test("an authenticated socket receives server broadcasts", async () => {
        const ws = await openSocket(tokens.admin);
        const frames: Array<{ type: string; payload?: unknown }> = [];
        ws.onmessage = (event) => frames.push(JSON.parse(String(event.data)) as { type: string; payload?: unknown });

        // Group creation is audited and broadcast over the hub — any write works.
        const created = await fetch(`${base}/api/v1/groups`, {
            method: "POST",
            headers: json(tokens.admin),
            body: JSON.stringify({ name: "WS Probe" }),
        });
        expect(created.status).toBe(201);

        const deadline = Date.now() + 5_000;
        while (Date.now() < deadline && !frames.some((f) => f.type === "audit")) {
            await new Promise((r) => setTimeout(r, 50));
        }
        const audit = frames.find((f) => f.type === "audit");
        expect(audit).toBeDefined();
        expect((audit?.payload as { action?: string }).action).toBe("group_create");
        ws.close();
    });

    test("a socket without a valid token never opens", async () => {
        let opened = false;
        const ws = new WebSocket(`${wsBase}/api/v1/ws?token=not-a-real-token`);
        ws.onopen = () => { opened = true; };
        await new Promise((resolve) => {
            const timer = setTimeout(resolve, 2_000);
            ws.onclose = () => { clearTimeout(timer); resolve(null); };
        });
        ws.close();
        expect(opened).toBe(false);
    });
});
