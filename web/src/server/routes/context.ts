import type { AppConfig } from "../config";
import { HttpError } from "./http";
import type { AuditSink } from "../../services/audit-log";
import type { DeviceStore } from "../../services/device-store";
import type { ControlService } from "../../services/control-service";
import type { RouterManager } from "../../services/router-manager";
import type { RustCli } from "../../services/rust-cli";
import type { ScheduleStore } from "../../services/scheduler";
import type { WatchManager } from "../../services/watch-manager";
import type { AuthService } from "../auth";
import type { EventHub } from "../sse";
import type { GroupRepo, ScanRepo } from "../../db/repos";

/** Everything a route handler may touch; built once in main.ts. */
export interface AppContext {
    config: AppConfig;
    cli: RustCli;
    store: DeviceStore;
    /** Device groups, persisted in SQLite (the legacy JSON inventory is gone). */
    groups: GroupRepo;
    /** Scan history, persisted in SQLite. */
    scans: ScanRepo;
    audit: AuditSink;
    hub: EventHub;
    auth: AuthService;
    watch: WatchManager;
    routerManager: RouterManager;
    control: ControlService;
    schedules: ScheduleStore;
}

/** Extracts a bearer token from the Authorization header, or null. */
export function bearerToken(request: Request): string | null {
    const header = request.headers.get("Authorization") ?? "";
    const match = /^Bearer\s+(\S+)$/.exec(header);
    return match ? match[1] : null;
}

/** Stable per-client key for rate limiting (local tool: mostly one client). */
export function clientKey(request: Request): string {
    return request.headers.get("X-Forwarded-For")?.split(",")[0].trim() || "localhost";
}

/** Throws 401 unless the request carries a valid bearer token. */
export function requireAuth(ctx: AppContext, request: Request): void {
    if (!ctx.auth.validate(bearerToken(request))) {
        throw new HttpError(401, "unauthorized", "authentication required");
    }
}