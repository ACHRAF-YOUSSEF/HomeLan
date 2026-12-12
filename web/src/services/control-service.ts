import type { AuditEntry, DeviceRecord, ScheduledAction } from "../shared/types";
import { HttpError, badRequest } from "../server/routes/http";
import type { AuditSink } from "./audit-log";
import type { DeviceStore } from "./device-store";
import type { RouterManager } from "./router-manager";
import type { ScheduleStore } from "./scheduler";

export interface ControlDeps {
    router: RouterManager;
    store: DeviceStore;
    audit: AuditSink;
    hub: { broadcast(type: "audit" | "control", payload: unknown): void };
    schedules: ScheduleStore;
    protectedIps: Set<string>;
    getGatewayIp: () => string | null;
}

/**
 * The control plane: every internet-access operation goes through here so the
 * invariants hold everywhere — protected devices (gateway, admin list) can
 * never be blocked, explicit confirmation is required for direct blocks, and
 * each attempt lands in the audit log with its outcome. Provider capability
 * failures propagate as RouterError (mapped to honest 5xx/501 responses); no
 * operation ever reports success without evidence from the router.
 */
export class ControlService {
    constructor(private readonly deps: ControlDeps) {}

    // ------------------------------------------------------------------ guards

    private assertUnprotected(ip: string): DeviceRecord {
        const gateway = this.deps.getGatewayIp();
        if (this.deps.protectedIps.has(ip) || (gateway !== null && ip === gateway)) {
            throw new HttpError(409, "conflict", `device ${ip} is protected and cannot be controlled`);
        }
        const device = this.deps.store.get(ip);
        if (!device) throw new HttpError(404, "not_found", `no known device with ip ${ip}`);
        return device;
    }

    private record(device: DeviceRecord): NonNullable<AuditEntry["target"]> {
        return { ip: device.ip, name: device.name ?? undefined };
    }

    // ------------------------------------------------------------------ direct control

    /**
     * Blocks (or unblocks) a device's internet access through the connected
     * router. `confirm` must be true — the UI sends an explicit confirmation
     * step first; this is defence in depth against accidental API calls.
     * Every attempt is audited, including rejected ones.
     */
    async setInternetAccess(
        actor: string,
        ip: string,
        action: "block" | "unblock",
        confirm: unknown,
    ): Promise<void> {
        let device: DeviceRecord | undefined;
        let executed = false;
        let failureMessage: string | null = null;

        try {
            if (confirm !== true) throw badRequest("explicit confirmation required: send confirm=true to execute control actions");
            device = this.assertUnprotected(ip);
            const target = { ip: device.ip, mac: device.mac ?? null, name: device.name ?? null };

            if (action === "block") await this.deps.router.blockInternet(target);
            else await this.deps.router.unblockInternet(target);

            executed = true;
        } catch (error) {
            failureMessage = error instanceof Error ? error.message : String(error);
            throw error; // route layer still maps it to a status code
        } finally {
            const entry = this.deps.audit.append({
                actor,
                action: `${action === "block" ? "block_internet" : "unblock_internet"} ${ip}`,
                target: device ? this.record(device) : { ip },
                detail: executed ? `router provider applied the change` : failureMessage ?? "rejected",
                result: executed ? "ok" : "error",
                error: executed ? null : failureMessage,
            });

            if (executed) {
                // A written firewall rule is real evidence of a block; after an
                // unblock we cannot measure recovery, so state stays "unknown".
                const state = action === "block" ? "blocked" : "unknown";
                this.deps.store.setInternetAccess(ip, state, action === "block" ? `blocked by ${actor}` : null);
            }

            this.deps.hub.broadcast("audit", entry);
            this.deps.hub.broadcast("control", { ip, action, ok: executed });
        }
    }

    // ------------------------------------------------------------------ schedules

    schedule(actor: string, input: { ip: string; action: unknown; at: unknown }): ScheduledAction {
        const device = this.assertUnprotected(input.ip);
        const action = input.action === "block" || input.action === "unblock"
            ? (input.action as "block" | "unblock")
            : badRequest("action must be 'block' or 'unblock'");

        if (typeof input.at !== "string") badRequest("at must be an ISO-8601 timestamp string");
        const atMs = Date.parse(input.at);
        if (Number.isNaN(atMs)) badRequest("at is not a valid timestamp");

        const windowError = this.validateWindow(atMs);
        if (windowError) badRequest(windowError);

        const item = this.deps.schedules.add({ ip: device.ip, action, atMs });
        this.deps.audit.append({
            actor,
            action: `schedule_${action} ${device.ip}`,
            target: this.record(device),
            detail: `fires at ${item.atMs === 0 ? "?" : new Date(item.atMs).toISOString()}`,
            result: "ok",
        });
        this.deps.hub.broadcast("control", { ip: device.ip, action: "schedule", ok: true });
        return item;
    }

    cancelSchedule(actor: string, id: string): void {
        if (!this.deps.schedules.list().some((s) => s.id === id)) {
            throw new HttpError(404, "not_found", `no schedule with id ${id}`);
        }
        this.deps.schedules.cancel(id);
        this.deps.audit.append({ actor, action: `schedule_cancel ${id}`, detail: "removed from queue", result: "ok" });
    }

    private validateWindow(atMs: number): string | null {
        const now = Date.now();
        if (atMs <= now) return "scheduled time must be in the future";
        if (atMs - now < 60_000) return "scheduled time must be at least 60 seconds ahead";
        if (atMs - now > 7 * 24 * 60 * 60_000) return "schedules may not extend more than 7 days out";
        return null;
    }

    /**
     * Executor invoked by the schedule queue when an entry fires. Runs with no
     * ambient request context: re-checks protection state inside setInternetAccess
     * and audits everything (both successes and failures) via its finally block.
     */
    async runScheduled(entry: ScheduledAction): Promise<void> {
        try {
            await this.setInternetAccess("scheduler", entry.ip, entry.action, true);
        } catch (error) {
            // Already audited; just surface the failure for operational visibility.
            console.error(`[control] scheduled ${entry.action} on ${entry.ip} failed: ${(error as Error).message}`);
        }
    }
}