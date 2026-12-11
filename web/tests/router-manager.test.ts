import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import { RouterManager } from "../src/services/router-manager";

const dirs: string[] = [];

function makeManager(): { manager: RouterManager; path: string } {
    const dir = mkdtempSync(join(tmpdir(), "pw-router-"));
    dirs.push(dir);
    const path = join(dir, "router.json");
    return { manager: new RouterManager(path), path };
}

afterAll(() => {
    for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe("RouterManager persistence", () => {
    test("saveConfig writes the file with 0600 permissions and reloads", () => {
        const { manager, path } = makeManager();
        expect(manager.configured).toBe(false);

        manager.saveConfig({ provider: "tplink", baseUrl: "http://192.168.0.1", username: "admin", password: "s3cret", enableFirewallControl: false });
        expect(existsSync(path)).toBe(true);
        const mode = statSync(path).mode & 0o777;
        expect(mode).toBe(0o600);

        const stored = JSON.parse(readFileSync(path, "utf8"));
        expect(stored.provider).toBe("tplink");
        expect(stored.password).toBe("s3cret");

        // A fresh manager over the same path must restore the configuration.
        const reloaded = new RouterManager(path);
        expect(reloaded.configured).toBe(true);
        expect(reloaded.safeConfig()).toMatchObject({ provider: "tplink", baseUrl: "http://192.168.0.1", username: "admin", hasPassword: true });
    });

    test("clearConfig removes the persisted file so a restart stays unconfigured", () => {
        const { manager, path } = makeManager();
        manager.saveConfig({ provider: "tplink", baseUrl: "http://192.168.0.1", username: "admin", password: "s3cret", enableFirewallControl: true });
        expect(existsSync(path)).toBe(true);

        manager.clearConfig();
        expect(manager.configured).toBe(false);
        expect(existsSync(path)).toBe(false);

        const reloaded = new RouterManager(path);
        expect(reloaded.configured).toBe(false);
    });

    test("clearConfig on an unconfigured manager is a no-op that stays unconfigured", () => {
        const { manager, path } = makeManager();
        manager.clearConfig(); // no file on disk; must not throw
        expect(manager.configured).toBe(false);
        expect(existsSync(path)).toBe(false);
    });
});