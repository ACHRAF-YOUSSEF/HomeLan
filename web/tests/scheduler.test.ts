import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import type { ScheduledAction } from "../src/shared/types";
import { MAX_SCHEDULE_HORIZON_MS, MIN_SCHEDULE_LEAD_MS, ScheduleStore, parseScheduleAtMs, validateScheduleWindow } from "../src/services/scheduler";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("parseScheduleAtMs", () => {
    test("valid ISO timestamps become epoch ms", () => {
        const at = "2026-06-01T12:00:00.000Z";
        expect(parseScheduleAtMs(at)).toBe(Date.parse(at));
    });

    test("garbage input returns null", () => {
        expect(parseScheduleAtMs("soonish")).toBeNull();
        expect(parseScheduleAtMs("")).toBeNull();
    });
});

describe("validateScheduleWindow", () => {
    const NOW = 1_700_000_000_000;

    test("past or present timestamps are rejected", () => {
        expect(validateScheduleWindow(NOW - 1, NOW)).toBe("in_past");
        expect(validateScheduleWindow(NOW, NOW)).toBe("in_past");
    });

    test("less than a minute ahead is too soon", () => {
        expect(validateScheduleWindow(NOW + 30_000, NOW)).toBe("too_soon");
        expect(validateScheduleWindow(NOW + MIN_SCHEDULE_LEAD_MS - 1, NOW)).toBe("too_soon");
    });

    test("exactly one minute ahead is valid", () => {
        expect(validateScheduleWindow(NOW + MIN_SCHEDULE_LEAD_MS, NOW)).toBeNull();
    });

    test("beyond the horizon is rejected", () => {
        expect(validateScheduleWindow(NOW + MAX_SCHEDULE_HORIZON_MS + 1, NOW)).toBe("too_far_out");
        expect(validateScheduleWindow(NOW + MAX_SCHEDULE_HORIZON_MS, NOW)).toBeNull();
    });
});

describe("ScheduleStore persistence", () => {
    const tmpDirs: string[] = [];

    afterAll(() => {
        for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true });
    });

    function freshPath(name: string): string {
        const dir = mkdtempSync(join(tmpdir(), `pw-sched-${name}-`));
        tmpDirs.push(dir);
        return join(dir, "schedules.json");
    }

    test("add() persists and cancel() removes entries", () => {
        const path = freshPath("crud");
        let fired = 0;
        const store = new ScheduleStore(path, async () => { fired++; });

        const item = store.add({ ip: "10.0.0.5", action: "block", atMs: Date.now() + 60_000 });
        expect(item.id).toBeTruthy();
        expect(item.createdAt).toBeTruthy();
        expect(fired).toBe(0); // far future — nothing fires yet

        const stored = JSON.parse(readFileSync(path, "utf8")) as ScheduledAction[];
        expect(stored.map((s) => s.ip)).toEqual(["10.0.0.5"]);

        expect(store.cancel(item.id)).toBe(true);
        expect(store.cancel("nope")).toBe(false);
        expect(JSON.parse(readFileSync(path, "utf8"))).toHaveLength(0);
    });

    test("future entries survive a reload by a new instance", () => {
        const path = freshPath("reload");
        const store1 = new ScheduleStore(path, async () => {});
        const item = store1.add({ ip: "10.9.8.7", action: "unblock", atMs: Date.now() + 60_000 });

        const fired2: ScheduledAction[] = [];
        const store2 = new ScheduleStore(path, async (action) => { fired2.push(action); });

        expect(store2.list().map((s) => s.id)).toEqual([item.id]);
        expect(fired2).toHaveLength(0); // still far in the future — no premature firing
    });

    test("an entry fires once and is dropped from storage", async () => {
        const path = freshPath("fire");
        const fired: ScheduledAction[] = [];
        const store = new ScheduleStore(path, async (action) => { fired.push(action); });

        store.add({ ip: "10.9.8.7", action: "unblock", atMs: Date.now() + 200 });

        await sleep(600);
        expect(fired).toHaveLength(1);
        expect(fired[0].ip).toBe("10.9.8.7");
        expect(JSON.parse(readFileSync(path, "utf8"))).toHaveLength(0);
    }, 5_000);

    test("list() returns entries ordered by fire time", () => {
        const path = freshPath("order");
        const store = new ScheduleStore(path, async () => {});

        store.add({ ip: "b", action: "block", atMs: Date.now() + 10_000 });
        store.add({ ip: "a", action: "unblock", atMs: Date.now() + 5_000 });
        expect(store.list().map((s) => s.ip)).toEqual(["a", "b"]);
    });
});
