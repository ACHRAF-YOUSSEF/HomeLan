import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { randomBytes } from "node:crypto";

const triple = Bun.spawnSync(["rustc", "-vV"]).stdout.toString().match(/^host: (.+)$/m)![1];
const binary = process.env.HOMELAN_TEST_PACKAGED === "1"
  ? resolve(import.meta.dir, "src-tauri/target/release", process.platform === "darwin"
    ? "bundle/macos/Homelan.app/Contents/MacOS/homelan-server"
    : process.platform === "win32" ? "homelan-server.exe" : "homelan-server")
  : resolve(import.meta.dir, "src-tauri/binaries/homelan-server-" + triple + (process.platform === "win32" ? ".exe" : ""));

test("compiled server boots offline, protects setup, reopens the same DB and exits on EOF", async () => {
  const data = mkdtempSync(join(tmpdir(), "homelan-sidecar-"));
  const password = randomBytes(16).toString("hex");
  try {
    const direct = Bun.spawnSync([binary], { cwd: data, env: {}, timeout: 3000 });
    expect(direct.exitCode).toBe(1);
    expect(direct.stderr.toString()).toContain("homelan-desktop");
    for (const mode of ["setup", "login"]) {
      const key = randomBytes(32).toString("hex");
      const child = Bun.spawn([binary], {
        cwd: data, env: { PORTWATCH_DATA_DIR: data, HOMELAN_DESKTOP_KEY: key },
        stdin: "pipe", stdout: "pipe", stderr: "inherit",
      });
      try {
        let output = "";
        const reader = child.stdout.getReader();
        const deadline = setTimeout(() => child.kill(), 10000);
        while (!output.includes("HOMELAN_READY")) {
          const read = await reader.read();
          if (read.done) throw new Error("Server exited before readiness");
          output += new TextDecoder().decode(read.value);
        }
        clearTimeout(deadline);
        const match = output.match(/HOMELAN_READY (\d+) (setup|login)/)!;
        expect(match[2]).toBe(mode);
        expect(output.includes(key)).toBe(false);
        const url = "http://127.0.0.1:" + match[1];
        for (const file of ["/", "/main.js", "/main.css", "/desktop.css", "/icon.svg"]) {
          const response = await fetch(url + file);
          expect(response.ok).toBe(true);
          const text = await response.text();
          expect(text.length).toBeGreaterThan(100);
          expect(text.includes("<!doctype html>")).toBe(file === "/");
        }
        const login = (pass: string, proof = "") => fetch(url + "/api/v1/login", {
          method: "POST", headers: { "Content-Type": "application/json", "X-Homelan-Setup": proof },
          body: JSON.stringify({ password: pass }),
        });
        expect((await fetch(url + "/api/health", { headers: { Origin: "https://other.invalid" } })).status).toBe(403);
        if (mode === "setup") {
          expect((await login(password)).status).toBe(403);
          expect((await login("short", key)).status).toBe(400);
        }
        const response = await login(password, mode === "setup" ? key : "");
        expect(response.status).toBe(200);
        const { data: session } = await response.json() as { data: {token: string} };
        const devices = await fetch(url + "/api/v1/devices", {headers: {Authorization: "Bearer " + session.token}});
        expect(devices.ok).toBe(true);
        expect((await login("another-password", key)).status).toBe(401);
        expect(existsSync(join(data, "initial-admin-password"))).toBe(false);
        child.stdin.end();
        const code = await Promise.race([child.exited, Bun.sleep(3000).then(() => -1)]);
        expect(code).toBe(0);
      } finally {
        if (child.exitCode === null) child.kill();
        await child.exited;
      }
    }
    const db = new Database(join(data, "portwatch.db"), {readonly: true});
    expect(db.query("SELECT COUNT(*) FROM users").values()).toEqual([[1]]);
    expect(db.query("PRAGMA integrity_check").values()).toEqual([["ok"]]);
    db.close();
  } finally {
    rmSync(data, { recursive: true, force: true });
  }
}, 30000);
