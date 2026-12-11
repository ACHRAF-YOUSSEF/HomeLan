import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ScheduledAction } from "../shared/types";

/** Hard bounds for scheduled actions (reject absurd timestamps early). */
export const MIN_SCHEDULE_LEAD_MS = 60_000; // at least a minute ahead
export const MAX_SCHEDULE_HORIZON_MS = 7 * 24 * 60 * 60_000; // at most 7 days out

/** Parses an ISO timestamp into epoch ms, or null when invalid. */
export function parseScheduleAtMs(iso: string): number | null {
    const atMs = Date.parse(iso);
    return Number.isNaN(atMs) ? null : atMs;
}

/** Validates that the schedule is in range relative to `now`; returns an error reason or null. */
export function validateScheduleWindow(
    atMs: number,
    now: number = Date.now(),
): "too_soon" | "too_far_out" | "in_past" | null {
    if (atMs <= now) return "in_past";
    if (atMs - now < MIN_SCHEDULE_LEAD_MS) return "too_soon";
    if (atMs - now > MAX_SCHEDULE_HORIZON_MS) return "too_far_out";
    return null;
}

/**
 * Persistent schedule of block/unblock actions. Each entry fires exactly once
 * via a timer and, when the provider supports it, is executed through the
 * injected callback (which performs the control operation + audit). Entries
 * survive restarts: on load, future-dated schedules are re-armed.
 */
export class ScheduleStore {
    private readonly items = new Map<string, ScheduledAction>();
    private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();

    constructor(
        private readonly path: string,
        private readonly onFire: (action: ScheduledAction) => Promise<void>,
    ) {
        this.load();
    }

    add(input: Omit<ScheduledAction, "id" | "createdAt">): ScheduledAction {
        const item: ScheduledAction = {
            ...input,
            id: crypto.randomUUID(),
            createdAt: new Date().toISOString(),
        };
        this.items.set(item.id, item);
        this.arm(item);
        this.save();
        return item;
    }

    cancel(id: string): boolean {
        if (!this.items.has(id)) return false;
        const timer = this.timers.get(id);
        if (timer) clearTimeout(timer);
        this.timers.delete(id);
        this.items.delete(id);
        this.save();
        return true;
    }

    list(): ScheduledAction[] {
        return [...this.items.values()].sort((a, b) => a.atMs - b.atMs);
    }

    /** Fires any overdue entries (used after restart if the clock jumped). */
    private arm(item: ScheduledAction): void {
        const delay = Math.max(0, item.atMs - Date.now());
        const timer = setTimeout(() => {
            this.timers.delete(item.id);
            void this.onFire(item)
                .catch((error) => console.error(`[scheduler] action ${item.id} failed:`, error))
                .finally(() => {
                    this.items.delete(item.id);
                    this.save();
                });
        }, delay);
        // Never hold the process open just for a scheduled control action.
        if (typeof timer.unref === "function") timer.unref();
        this.timers.set(item.id, timer);
    }

    private load(): void {
        if (!existsSync(this.path)) return;
        try {
            const stored = JSON.parse(readFileSync(this.path, "utf8")) as ScheduledAction[];
            for (const item of Array.isArray(stored) ? stored : []) {
                this.items.set(item.id, item);
                if (item.atMs > Date.now()) this.arm(item);
            }
        } catch {
            console.warn(`[scheduler] could not parse ${this.path}; starting empty`);
        }
    }

    private save(): void {
        mkdirSync(dirname(this.path), { recursive: true });
        writeFileSync(this.path, JSON.stringify([...this.items.values()], null, 2) + "\n", "utf8");
    }
}