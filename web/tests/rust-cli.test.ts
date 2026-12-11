import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { RustCli, RustCliError } from "../src/services/rust-cli";

/**
 * The Rust CLI boundary is exercised through fake executables with baked-in
 * behaviour (process.env mutations do not reliably reach Bun.spawn children),
 * so spawn/parse/error paths are tested without touching a network.
 */

let dir: string;
let argvLog: string;

interface StubOpts {
    output?: string;
    stderr?: string;
    code?: number;
}

function shSingleQuoted(value: string): string {
    return `'${value.replaceAll("'", "'\\''")}'`;
}

function makeStub(name: string, opts: StubOpts = {}): string {
    const path = join(dir, `${name}.sh`);
    const script = [
        "#!/bin/sh",
        `printf '%s\\n' "$*" >> ${shSingleQuoted(argvLog)}`,
        opts.stderr !== undefined ? `printf '%s\\n' ${shSingleQuoted(opts.stderr)} >&2` : "",
        `printf '%s\\n' ${shSingleQuoted(opts.output ?? "")}`,
        `exit ${opts.code ?? 0}`,
        "",
    ].filter((line) => line !== "").join("\n");
    writeFileSync(path, script, { mode: 0o755 });
    return path;
}

const DISCOVER_JSON = JSON.stringify({
    subnet: "10.0.0.0/24",
    scanned_at: "2026-01-01T00:00:00Z",
    device_count: 2,
    devices: [
        { ip: "10.0.0.1", hostname: "gw.local", mac: "aa:bb:cc:dd:ee:ff" },
        { ip: "10.0.0.8", hostname: null, mac: null },
    ],
});

const PORTS_JSON = JSON.stringify({ host: "10.0.0.5", duration_ms: 42, open_count: 1, results: [{ port: 80, open: true }, { port: 8080, open: false }] });

function clearArgvLog(): void { rmSync(argvLog, { force: true }); }

beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "pw-ruststub-"));
    argvLog = join(dir, "argv.log");
});

afterAll(() => { rmSync(dir, { recursive: true, force: true }); });

describe("RustCli --json parsing", () => {
    test("discovers with the exact expected argv order", async () => {
        const bin = makeStub("discover-ok", { output: DISCOVER_JSON });
        clearArgvLog();

        const result = await new RustCli(bin).discover("10.0.0.0/24", 1);

        expect(result.device_count).toBe(2);
        expect(result.devices[0].ip).toBe("10.0.0.1");

        // Argv-log proof: single argv entries, no shell word-splitting or interpolation.
        expect(readFileSync(argvLog, "utf8").trim().split(" ")).toEqual(["discover", "--subnet", "10.0.0.0/24", "--timeout", "1", "--json"]);
    });

    test("metacharacters in the subnet are passed verbatim, never interpolated", async () => {
        const bin = makeStub("discover-ok", { output: DISCOVER_JSON });
        const evil = "10.0.0.0/24; touch /tmp/opencode/pwned-marker";
        clearArgvLog();

        await new RustCli(bin).discover(evil, 1);

        expect(readFileSync(argvLog, "utf8")).toContain(evil); // one single argv element
        expect(existsSync("/tmp/opencode/pwned-marker")).toBe(false); // nothing executed
    });

    test("ignores leading blank lines before the JSON document", async () => {
        const bin = makeStub("discover-blank", { output: `\n\n${DISCOVER_JSON}\n` });
        const result = await new RustCli(bin).discover("10.0.0.0/24", 1);
        expect(result.device_count).toBe(2);
    });

    test("ports request de-duplicates and joins the port list", async () => {
        const bin = makeStub("ports-ok", { output: PORTS_JSON });
        clearArgvLog();

        const result = await new RustCli(bin).ports({ host: "10.0.0.5", ports: [80, 80, 8080] });

        expect(result.open_count).toBe(1);
        expect(readFileSync(argvLog, "utf8")).toContain("--ports 80,8080");
    });

    test("history path is forwarded when provided", async () => {
        const bin = makeStub("discover-ok", { output: DISCOVER_JSON });
        clearArgvLog();

        await new RustCli(bin).discover("10.0.0.0/24", 1, "/tmp/history.json");
        expect(readFileSync(argvLog, "utf8")).toContain("--history /tmp/history.json");
    });

    test("non-zero exit surfaces the CLI's human-readable error message", async () => {
        const bin = makeStub("fail", { code: 2, stderr: "portwatch: error: subnet is not a valid CIDR" });
        const cli = new RustCli(bin);

        await expect(cli.discover("nonsense", 1)).rejects.toMatchObject({ name: "RustCliError", exitCode: 2 });

        try {
            await cli.discover("nonsense", 1);
            throw new Error("should have thrown");
        } catch (error) {
            expect(error).toBeInstanceOf(RustCliError);
            expect((error as RustCliError).message).toContain("subnet is not a valid CIDR");
        }
    });

    test("unparseable stdout becomes a descriptive failure", async () => {
        const bin = makeStub("garbage", { output: "{not json" });
        await expect(new RustCli(bin).info()).rejects.toThrow(/unparseable output/);
    });

    test("empty stdout is an error, not silent success", async () => {
        const bin = makeStub("empty", {});
        await expect(new RustCli(bin).info()).rejects.toThrow(/produced no output/);
    });
});
