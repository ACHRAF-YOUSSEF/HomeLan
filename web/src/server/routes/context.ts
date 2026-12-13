import type { AppConfig } from "../config";
import { HttpError } from "./http";
import type { AuditSink } from "../../services/audit-log";
import type { DeviceStore } from "../../services/device-store";
import type { ControlService } from "../../services/control-service";
import type { RouterManager } from "../../services/router-manager";
import type { RouterWriteService } from "../../services/router-write-service";
import type { DnsManager } from "../../services/dns-manager";
import type { DnsQueryLogIngest } from "../../services/dns-query-log";
import type { EngineClient } from "../../services/engine-client";
import type { ScheduleStore } from "../../services/scheduler";
import type { WatchManager } from "../../services/watch-manager";
import type { AuthSession, AuthService } from "../auth";
import type { WsHub } from "../ws-hub";
import type { UserRole } from "../../shared/types";
import type { AlertRepo, DnsQueryRepo, DnsSyncStateRepo, GroupRepo, PolicyRepo, ScanRepo, ServiceSeedRepo, TrafficFlowRepo, CaptureSourceRepo, AnnouncementRepo } from "../../db/repos";
import type { DnsPolicyEngine } from "../../services/dns-policy";
import type { FlowIngest } from "../../services/flow-ingest";
import type { SecurityLoop } from "../../services/security-loop";
import type { ZKTecoService } from "../../services/zkteco-service";

/** Everything a route handler may touch; built once in main.ts. */
export interface AppContext {
    config: AppConfig;
    engine: EngineClient;
    store: DeviceStore;
    /** Device groups, persisted in SQLite (the legacy JSON inventory is gone). */
    groups: GroupRepo;
    /** Scan history, persisted in SQLite. */
    scans: ScanRepo;
    /** Well-known port → service-name seeds (labels only, migration 004). */
    services: ServiceSeedRepo;
    /** Lightweight unknown-device alerts (commit M, migration 005). */
    alerts: AlertRepo;
    audit: AuditSink;
    hub: WsHub;
    auth: AuthService;
    /** The authenticated caller for this request; null on public routes. */
    session: AuthSession | null;
    watch: WatchManager;
    routerManager: RouterManager;
    /** DNS instance integration (Phase 3): AdGuard Home and beyond. */
    dnsManager: DnsManager;
    /** Query-log mirror ingestion + retention (commit P, migration 006). */
    dnsIngest: DnsQueryLogIngest;
    /** The mirror's read side: coverage aggregation (commit S, audit §16.6). */
    dnsQueries: DnsQueryRepo;
    /** The authoritative DNS policy store (commit Q, migration 007). */
    dnsPolicies: PolicyRepo;
    /** Per-instance reconciliation state for DNS policies. */
    dnsSyncState: DnsSyncStateRepo;
    /** Reconciles the policy store onto the DNS instance (timer + manual). */
    dnsPolicyEngine: DnsPolicyEngine;
    /** Traffic-flow mirror ingestion + retention (commit U, migration 008). */
    flowIngest: FlowIngest;
    /** Security loop (commit Y): engine anomalies, DNS heuristics and
     *  suspicious-service findings folded into the alert model. */
    securityLoop: SecurityLoop;
    /** The mirror's read side: aggregated flows (commit V builds on this). */
    trafficFlows: TrafficFlowRepo;
    /** Registry of capture sources Homelan has actually talked to. */
    captureSources: CaptureSourceRepo;
    control: ControlService;
    /** Staged router-write workflow (Phase 6 commit AD): preview → approve
     *  → apply, with read-back verification and rollback. Disabled until
     *  every precondition holds (audit §17). */
    routerWrites: RouterWriteService;
    schedules: ScheduleStore;
    /** Dashboard announcements (Phase 6, commit AA — migration 011). */
    announcements: AnnouncementRepo;
    /** ZKTeco attendance surface (Phase 7 foundation, commit AE — migration
     *  012). Registration + honest status today; no protocol implemented
     *  until a terminal model is identified (audit §19). */
    zkteco: ZKTecoService;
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

/** Throws 401 unless the request carries a valid bearer token; returns the session. */
export function requireAuth(ctx: AppContext, request: Request): AuthSession {
    const session = ctx.auth.validate(bearerToken(request));
    if (!session) {
        throw new HttpError(401, "unauthorized", "authentication required");
    }
    return session;
}

const ROLE_RANK: Record<UserRole, number> = { viewer: 1, operator: 2, admin: 3 };

/** Throws 403 unless the session's role meets the route's minimum. */
export function requireRole(session: AuthSession | null, min: UserRole): void {
    if (!session) {
        throw new HttpError(401, "unauthorized", "authentication required");
    }
    if (ROLE_RANK[session.role] < ROLE_RANK[min]) {
        throw new HttpError(403, "forbidden", `this action requires the '${min}' role or higher`);
    }
}

/**
 * Username for audit entries. Request handlers always have a session; the
 * fallback covers non-request contexts (the schedule executor audits as
 * "scheduler" through its own call path, this is just belt-and-braces).
 */
export function actorOf(ctx: AppContext): string {
    return ctx.session?.username ?? "system";
}