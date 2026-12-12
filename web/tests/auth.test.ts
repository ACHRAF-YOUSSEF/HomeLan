import { describe, expect, test } from "bun:test";
import type { Database } from "bun:sqlite";
import { openDatabase } from "../src/db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../src/db/migrations";
import { AuditRepo, SessionRepo, UserRepo } from "../src/db/repos";
import { AuthService } from "../src/server/auth";

const PASSWORD = "correct-horse-battery-staple";

/**
 * AuthService unit tests on an in-memory database. These cover the pieces
 * the end-to-end suite cannot easily reach: bootstrap-once semantics,
 * persistence across service instances (restarts), expiry, and the rate
 * limiter. The e2e suite (server.test.ts) covers the HTTP surface.
 */
function setup() {
    const db: Database = openDatabase(":memory:");
    runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    const users = new UserRepo(db);
    const sessions = new SessionRepo(db);
    const audit = new AuditRepo(db);
    return { db, users, sessions, audit, makeAuth: () => new AuthService(users, sessions, audit) };
}

describe("AuthService", () => {
    test("bootstrapAdmin creates the admin account exactly once", async () => {
        const s = setup();
        const auth = s.makeAuth();

        expect(await auth.bootstrapAdmin(PASSWORD, false)).toBe(true);
        const admin = s.users.findByUsername("admin");
        expect(admin?.role).toBe("admin");
        expect(admin?.password_hash.startsWith("$argon2id$")).toBe(true);

        // A second bootstrap (e.g. a changed env var on restart) must not
        // touch the existing account — the database is authoritative.
        const hashBefore = admin!.password_hash;
        expect(await auth.bootstrapAdmin("something-else", false)).toBe(false);
        expect(s.users.findByUsername("admin")?.password_hash).toBe(hashBefore);

        const entry = s.audit.readTail(10).find((e) => e.action === "admin_bootstrap");
        expect(entry?.actor).toBe("admin");
        expect(entry?.detail).toContain("password from environment");
    });

    test("login verifies the argon2id hash and reports identity", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);

        const session = await auth.login("client-a", "admin", PASSWORD);
        expect(session).not.toBeNull();
        expect(session!.username).toBe("admin");
        expect(session!.role).toBe("admin");
        expect(session!.token).toMatch(/^[0-9a-f]{64}$/);
        expect(session!.expiresAtMs).toBeGreaterThan(Date.now());

        const entry = s.audit.readTail(10).find((e) => e.action === "login");
        expect(entry?.actor).toBe("admin");
    });

    test("wrong passwords and unknown usernames are rejected", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);

        expect(await auth.login("client-b", "admin", "definitely-wrong")).toBeNull();
        expect(await auth.login("client-c", "nobody", PASSWORD)).toBeNull();
    });

    test("non-admin roles log in carrying their own role", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);
        s.users.create("ops", await Bun.password.hash("ops-pass", { algorithm: "argon2id" }), "operator");

        const session = await auth.login("client-d", "ops", "ops-pass");
        expect(session?.role).toBe("operator");
        expect(session?.username).toBe("ops");
    });

    test("sessions are persistent: a fresh AuthService validates an existing token", async () => {
        const s = setup();
        const auth1 = s.makeAuth();
        await auth1.bootstrapAdmin(PASSWORD, false);
        const session = await auth1.login("client-e", "admin", PASSWORD);

        // A brand-new service over the same database simulates a server
        // restart; the token must still work (stored hash, not memory).
        const auth2 = s.makeAuth();
        const validated = auth2.validate(session!.token);
        expect(validated?.username).toBe("admin");
        expect(validated?.role).toBe("admin");
        expect(validated?.expiresAtMs).toBe(session!.expiresAtMs);
    });

    test("validate rejects missing, garbage, and expired tokens", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);
        const session = await auth.login("client-f", "admin", PASSWORD);

        expect(auth.validate(null)).toBeNull();
        expect(auth.validate(undefined)).toBeNull();
        expect(auth.validate("deadbeef")).toBeNull();

        // Force the stored expiry into the past; lazy cleanup removes it.
        s.db.query("UPDATE sessions SET expires_at = ?").run(Date.now() - 1);
        expect(auth.validate(session!.token)).toBeNull();
    });

    test("revoke kills the session immediately", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);
        const session = await auth.login("client-g", "admin", PASSWORD);

        expect(auth.validate(session!.token)).not.toBeNull();
        auth.revoke(session!.token);
        expect(auth.validate(session!.token)).toBeNull();
    });

    test("five failed logins lock the client key for the window", async () => {
        const s = setup();
        const auth = s.makeAuth();
        await auth.bootstrapAdmin(PASSWORD, false);

        for (let i = 0; i < 5; i++) {
            expect(await auth.login("locked", "admin", "wrong")).toBeNull();
        }
        // Even the correct password is refused now: the lockout is per-client.
        expect(await auth.login("locked", "admin", PASSWORD)).toBeNull();
        // A different client key is unaffected.
        expect(await auth.login("other", "admin", PASSWORD)).not.toBeNull();
    });
});