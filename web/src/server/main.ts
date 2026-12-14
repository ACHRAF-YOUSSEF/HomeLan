import type { Database } from "bun:sqlite";
import type { WsConnectionData } from "./ws-hub";
import { extname, join, resolve } from "node:path";
import { writeFileSync } from "node:fs";
import { loadConfig } from "./config";
import { AuthService, tokenHash } from "./auth";
import { WsHub } from "./ws-hub";
import { openDatabase } from "../db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../db/migrations";
import { importJsonState } from "../db/importer";
import { AlertRepo, AnnouncementRepo, AttendanceRepo, AuditRepo, CaptureSourceRepo, DeviceEventRepo, DeviceRepo, DnsProviderRepo, DnsQueryRepo, DnsSyncStateRepo, GroupRepo, IdentityRepo, PolicyRepo, ScanRepo, ServiceSeedRepo, SessionRepo, TrafficFlowRepo, UserRepo } from "../db/repos";
import { DeviceStore } from "../services/device-store";
import { EngineClient } from "../services/engine-client";
import { WatchManager } from "../services/watch-manager";
import { RouterManager } from "../services/router-manager";
import { DnsManager } from "../services/dns-manager";
import { DnsQueryLogIngest } from "../services/dns-query-log";
import { DnsPolicyEngine } from "../services/dns-policy";
import { FlowIngest } from "../services/flow-ingest";
import { SecurityLoop } from "../services/security-loop";
import { ControlService } from "../services/control-service";
import { RouterWriteService } from "../services/router-write-service";
import { ZKTecoService } from "../services/zkteco-service";
import { ScheduleStore } from "../services/scheduler";
import type { ScheduledAction, UserRole } from "../shared/types";
import type { AppContext } from "./routes/context";
import { bearerToken, requireAuth, requireRole } from "./routes/context";
import { HttpError, toErrorResponse } from "./routes/http";
import * as system from "./routes/system-routes";
import * as scan from "./routes/scan-routes";
import * as devices from "./routes/device-routes";
import * as alerts from "./routes/alert-routes";
import * as router from "./routes/router-routes";
import * as dns from "./routes/dns-routes";
import * as traffic from "./routes/traffic-routes";
import * as security from "./routes/security-routes";
import * as control from "./routes/control-routes";
import * as announcements from "./routes/announcement-routes";
import * as office from "./routes/office-routes";
import * as zkteco from "./routes/zkteco-routes";
import { v1Dispatch } from "./routes/v1";

// The desktop parent supplies a fresh random proof, independent of the
// engine credential. Only the first launch needs it in the webview.
const desktopKey = process.env.HOMELAN_DESKTOP_KEY;
if (desktopKey && !/^[0-9a-f]{64}$/.test(desktopKey)) throw new Error("Invalid desktop launch configuration");

/**
 * Opens the authoritative SQLite store, applies pending migrations, and folds
 * in any legacy JSON state (audit.jsonl, inventory.json) exactly once. The
 * JSON originals are only ever read — they stay in place as backup.
 */
function openAuthoritativeStore(dataDir: string): Database {
    const db = openDatabase(join(dataDir, "portwatch.db"));
    const applied = runMigrations(db, BUNDLED_MIGRATIONS_DIR);
    if (applied > 0) console.log(`[db] applied ${applied} migration(s)`);

    const report = importJsonState(db, dataDir);
    for (const warning of report.warnings) console.warn(`[db] import warning: ${warning}`);
    if (report.imported.length > 0) {
        console.log(
            `[db] imported legacy JSON state (${report.imported.join(", ")}): ` +
                `${report.auditLines} audit entries, ${report.overlays} overlays, ` +
                `${report.groups} groups, ${report.placeholderDevices} placeholder devices`,
        );
    }
    return db;
}

async function buildContext(): Promise<{ ctx: AppContext; bootstrapped: boolean }> {
    const config = loadConfig();

    const db = openAuthoritativeStore(config.dataDir);
    const alertRepo = new AlertRepo(db);
    const deviceRepo = new DeviceRepo(db);
    const store = new DeviceStore(undefined, {
        devices: deviceRepo,
        scans: new ScanRepo(db),
        identities: new IdentityRepo(db),
        events: new DeviceEventRepo(db),
        alerts: alertRepo,
    });
    const groups = new GroupRepo(db);
    const scans = new ScanRepo(db);
    const services = new ServiceSeedRepo(db);
    // Dashboard announcements (Phase 6, commit AA): DB-backed broadcast
    // medium, admin-posted, role-audience-filtered reads.
    const announcementRepo = new AnnouncementRepo(db);
    const engine = new EngineClient({ url: config.engineUrl, token: config.engineToken });
    const hub = new WsHub();
    const audit = new AuditRepo(db);

    // Desktop setup asks for a password in the first window. Web deployment
    // seeds it here. Both use the same users and hashed session records.
    const users = new UserRepo(db);
    const auth = new AuthService(users, new SessionRepo(db), audit);
    if (!desktopKey && config.adminPasswordGenerated && users.count() === 0) {
        // Fail before creating an inaccessible account if handoff is impossible.
        writeFileSync(join(config.dataDir, "initial-admin-password"), config.adminPassword + "\n", {
            mode: 0o600, flag: "wx",
        });
    }
    const desktopSetup = desktopKey && users.count() === 0 ? { key: desktopKey } : undefined;
    const bootstrapped = !desktopKey && await auth.bootstrapAdmin(config.adminPassword, config.adminPasswordGenerated);
    config.adminPassword = "";

    const watch = new WatchManager({
        engine,
        store,
        broadcast: (type, payload) => hub.broadcast(type as never, payload),
    });

    const routerManager = new RouterManager(join(config.dataDir, "router.json"), (status) => hub.broadcast("router_status", status));
    const dnsManager = new DnsManager(join(config.dataDir, "dns.json"), (status) => hub.broadcast("dns_status", status));
    // Query-log mirror: pulls from the DNS instance on a timer into SQLite
    // (ingestion only — never the policy store), with its own retention.
    const dnsProviders = new DnsProviderRepo(db);
    const dnsQueries = new DnsQueryRepo(db);
    const dnsIngest = new DnsQueryLogIngest(
        dnsManager,
        { queries: dnsQueries, providers: dnsProviders, devices: deviceRepo },
        { retentionDays: config.dnsQueryRetentionDays },
    );
    // Policy reconciliation (commit Q): SQLite is authoritative; the engine
    // is the only writer of the instance's user-rule slot, behind an
    // ownership guard. The timer no-ops unless configured + write control.
    const dnsPolicies = new PolicyRepo(db);
    const dnsSyncState = new DnsSyncStateRepo(db);
    const dnsPolicyEngine = new DnsPolicyEngine(
        dnsManager,
        { policies: dnsPolicies, syncState: dnsSyncState, providers: dnsProviders, devices: deviceRepo, groups },
        { reconcileIntervalMs: config.dnsPolicySyncIntervalSeconds * 1000 },
    );

    // Traffic-flow mirror (commit U): pulls the engine's aggregated capture
    // flows into SQLite on a timer (the engine never persists), upserts the
    // capture-source registry row, and prunes by retention. No-ops while the
    // engine is unconfigured and records honest errors while unreachable.
    const trafficFlows = new TrafficFlowRepo(db);
    const captureSources = new CaptureSourceRepo(db);
    const flowIngest = new FlowIngest(engine, {
        flows: trafficFlows,
        sources: captureSources,
        devices: deviceRepo,
    }, { retentionDays: config.flowRetentionDays });

    // Security loop (commit Y): engine anomaly findings, DNS heuristics over
    // the query mirror, and curated suspicious-service findings all fold
    // into the alert model on one timer. The engine sections no-op while the
    // engine is unconfigured; the local sections always run.
    const securityLoop = new SecurityLoop(engine, {
        alerts: alertRepo,
        devices: deviceRepo,
        dnsQueries,
        seeds: services,
        onAlertRaised: (alert) => hub.broadcast("alert_updated", alert),
    });

    // Schedule executor is injected after ControlService because the two are
    // mutually dependent; wire the callback through a mutable holder.
    let control: ControlService | null = null;
    const schedules = new ScheduleStore(join(config.dataDir, "schedules.json"), async (action: ScheduledAction) => {
        if (!control) return; // fires only after wiring completes below
        await control.runScheduled(action);
    });

    control = new ControlService({
        router: routerManager,
        store,
        audit,
        hub,
        schedules,
        protectedIps: config.protectedIps,
        getGatewayIp: () => lastGatewayIp,
    });

    // Staged router-write workflow (commit AD): preview → approve → apply,
    // with read-back verification and rollback. Disabled until every
    // precondition holds (audit §17); execution goes through `control` so
    // its invariants hold for every applied change.
    const routerWrites = new RouterWriteService({
        router: routerManager,
        control,
        store,
        audit,
        hub,
        protectedIps: config.protectedIps,
        getGatewayIp: () => lastGatewayIp,
    });

    // ZKTeco attendance surface (Phase 7 foundation, commit AE): the
    // registration schema and API are real; no protocol is implemented
    // until a terminal model is identified (audit §19), so every probe
    // fails with the honest reason instead of a simulated success.
    const zktecoService = new ZKTecoService({ devices: new AttendanceRepo(db), audit, hub });

    return {
        ctx: { config, engine, store, groups, scans, services, alerts: alertRepo, audit, hub, auth, desktopSetup, session: null, watch, routerManager, dnsManager, dnsIngest, dnsQueries, dnsPolicies, dnsSyncState, dnsPolicyEngine, flowIngest, securityLoop, trafficFlows, captureSources, control, routerWrites, schedules, announcements: announcementRepo, zkteco: zktecoService },
        bootstrapped,
    };
}

// Gateway IP is refreshed on every info/discover call so it can never be blocked.
let lastGatewayIp: string | null = null;
async function refreshGateway(ctx: AppContext): Promise<void> {
    try {
        const info = await ctx.engine.info();
        if (info.gateway?.address) lastGatewayIp = info.gateway.address;
    } catch {
        // Engine unavailable: keep the previous value rather than unprotecting.
    }
}

/**
 * Minimum role for an authenticated route. Reads are viewer-level;
 * operational writes (scanning, device/group edits, internet control,
 * schedules) need operator; anything touching router credentials or
 * account management needs admin.
 */
function minRoleFor(method: string, segments: string[]): UserRole {
    const resource = segments[1];
    // Attendance (Phase 7) is special-cased before the generic GET rule:
    // punch records are personal data (audit §14.6), so reading them needs
    // operator even though generic reads are viewer-level. Registration and
    // probes are operational acts; status/device reads stay viewer-level.
    if (resource === "zkteco") {
        if (method === "GET") return segments[4] === "events" ? "operator" : "viewer";
        return "operator";
    }
    if (method === "GET") return "viewer";
    if (resource === "logout") return "viewer"; // anyone may end their own session
    if (resource === "discover" || resource === "ports") return "operator";
    if (resource === "watch" && method === "POST") return "operator";
    // Capture start/stop are operational acts (like scanning/watch); the
    // traffic mirror reads stay viewer-level via the GET rule above.
    if (resource === "traffic" && method === "POST") return "operator";
    // A manual security tick is an operational act (like capture control);
    // the security reads (status, anomaly feed) stay viewer-level.
    if (resource === "security" && method === "POST") return "operator";
    // Office probing is an operational act (like scanning); the office
    // inventory reads (commit AC) stay viewer-level via the GET rule.
    if (resource === "office" && method === "POST") return "operator";
    if (resource === "devices" && method === "PATCH") return "operator";
    if (resource === "alerts" && method === "POST") return "operator"; // dismissing is an operational act
    if (resource === "groups" || resource === "control" || resource === "schedules") return "operator";
    // DNS policies are operational writes (like groups); the DNS config
    // itself (credentials) stays admin-only below.
    if (resource === "dns" && segments[2] === "policies") return "operator";
    return "admin"; // router configuration & credentials, future user management
}

async function apiRoute(request: Request, ctx: AppContext): Promise<Response> {
    const url = new URL(request.url);
    const segments = url.pathname.split("/").filter(Boolean); // ["api", ...]
    const method = request.method.toUpperCase();

    // --- public endpoints -------------------------------------------------
    if (method === "POST" && segments[1] === "login") return system.handleLogin(request, ctx);
    if (method === "GET" && segments[1] === "health") return system.handleHealth(ctx);
    if (method === "GET" && segments[1] === "auth" && segments[2] === "check") {
        // Validity probe: must answer `{authenticated:false}` for revoked/expired
        // tokens instead of 401ing, so clients can distinguish session state.
        return system.handleAuthCheck(ctx.auth.validate(bearerToken(request)));
    }

    // --- authenticated endpoints -------------------------------------------
    const session = requireAuth(ctx, request);
    requireRole(session, minRoleFor(method, segments));
    const scoped: AppContext = { ...ctx, session }; // handlers audit as this caller

    const [, resource] = segments; // segments[0] === "api"
    switch (resource) {
        case "logout":
            if (method === "POST") return system.handleLogout(request, scoped);
            break;
        case "info":
            if (method === "GET") {
                void refreshGateway(ctx); // fire-and-forget: keep gateway protection fresh
                return scan.handleInfo(scoped);
            }
            break;
        case "discover":
            if (method === "POST") return scan.handleDiscover(request, scoped);
            break;
        case "ports":
            if (method === "POST") return scan.handlePorts(request, scoped);
            break;
        case "history":
            if (method === "GET") return scan.handleHistory(request, scoped);
            break;
        case "watch": {
            const action = segments[2];
            if (method === "GET" && !action) return scan.handleWatchStatus(scoped);
            if (method === "POST" && action && ["start", "pause", "resume", "stop"].includes(action)) {
                return scan.handleWatchAction(action, request, scoped);
            }
            break;
        }
        case "devices": {
            const ip = segments[2];
            if (method === "GET" && !ip) return devices.handleDeviceList(scoped);
            if (ip) {
                if (method === "GET" && segments[3] === "identity") return devices.handleDeviceIdentity(ip, scoped);
                if (method === "GET" && !segments[3]) return devices.handleDeviceGet(ip, scoped);
                if (method === "PATCH" && !segments[3]) return devices.handleDevicePatch(ip, request, scoped);
            }
            break;
        }
        case "groups": {
            const id = segments[2];
            if (method === "POST" && !id) return devices.handleGroupCreate(request, scoped);
            if (id) {
                if (method === "DELETE" && segments[3] !== "members") return devices.handleGroupDelete(id, scoped);
                if (method === "POST" && segments[3] === "members") return devices.handleGroupAddMember(id, request, scoped);
                if (method === "DELETE" && segments[3] === "members") return devices.handleGroupRemoveMember(id, request, scoped);
            }
            break;
        }
        case "router": {
            const sub = segments[2];
            if (method === "GET" && !sub) return router.handleRouterStatus(scoped);
            if (method === "PUT" && !sub) return router.handleRouterSave(request, scoped);
            if (method === "DELETE" && !sub) return router.handleRouterClear(scoped);
            if (method === "POST" && sub === "test") return router.handleRouterTest(scoped);
            if (method === "GET" && sub === "clients") return router.handleRouterClients(scoped);
            if (method === "POST" && sub === "diagnostics") return router.handleRouterDiagnostics(request, scoped);
            if (method === "POST" && sub === "sync-clients") return router.handleRouterSyncClients(scoped);
            // Staged write workflow (commit AD): gate read is viewer-level via
            // the GET rule; preview/approve/apply fall through to admin.
            if (sub === "writes") {
                if (method === "GET" && !segments[3]) return router.handleWriteGate(scoped);
                if (method === "POST" && segments[3] === "preview") return router.handleWritePreview(request, scoped);
                if (method === "POST" && segments[3] === "approve") return router.handleWriteApprove(request, scoped);
                if (method === "POST" && segments[3] === "apply") return router.handleWriteApply(request, scoped);
            }
            break;
        }
        case "bandwidth":
            if (method === "GET") return router.handleBandwidth(request, scoped);
            break;
        case "dns": {
            const sub = segments[2];
            if (method === "GET" && !sub) return dns.handleDnsStatus(scoped);
            if (method === "PUT" && !sub) return dns.handleDnsSave(request, scoped);
            if (method === "DELETE" && !sub) return dns.handleDnsClear(scoped);
            if (method === "POST" && sub === "test") return dns.handleDnsTest(scoped);
            if (method === "GET" && sub === "querylog") return dns.handleDnsQueryLog(request, scoped);
            if (method === "GET" && sub === "coverage") return dns.handleDnsCoverage(request, scoped);
            if (method === "GET" && sub === "clients") return dns.handleDnsClients(scoped);
            if (method === "GET" && sub === "filtering") return dns.handleDnsFiltering(scoped);
            if (method === "GET" && sub === "rewrites") return dns.handleDnsRewrites(scoped);
            if (method === "GET" && sub === "access-list") return dns.handleDnsAccessList(scoped);
            if (sub === "policies") {
                const action = segments[3];
                if (!action && method === "GET") return dns.handlePolicyList(scoped);
                if (!action && method === "POST") return dns.handlePolicyCreate(request, scoped);
                if (action === "sync" && method === "POST") return dns.handlePolicySync(scoped);
                if (action === "preview" && method === "GET") return dns.handlePolicyPreview(scoped);
                if (action && segments[4] === "history" && method === "GET") return dns.handlePolicyHistory(action, scoped);
                if (action && !segments[4] && method === "GET") return dns.handlePolicyGet(action, scoped);
                if (action && !segments[4] && method === "PUT") return dns.handlePolicyUpdate(action, request, scoped);
                if (action && !segments[4] && method === "DELETE") return dns.handlePolicyDelete(action, scoped);
            }
            break;
        }
        case "traffic": {
            const sub = segments[2];
            if (method === "GET" && sub === "status") return traffic.handleTrafficStatus(scoped);
            if (method === "GET" && sub === "flows") return traffic.handleTrafficFlows(request, scoped);
            if (method === "POST" && sub === "capture" && segments[3] === "start") return traffic.handleCaptureStart(request, scoped);
            if (method === "POST" && sub === "capture" && segments[3] === "stop") return traffic.handleCaptureStop(scoped);
            break;
        }
        case "security": {
            const sub = segments[2];
            if (method === "GET" && sub === "status") return security.handleSecurityStatus(scoped);
            if (method === "GET" && sub === "anomalies") return security.handleSecurityAnomalies(scoped);
            if (method === "POST" && sub === "scan" && !segments[3]) return security.handleSecurityScan(scoped);
            break;
        }
        case "control": {
            const action = segments[2];
            if (method === "POST" && action === "block") return control.handleBlock(request, scoped);
            if (method === "POST" && action === "unblock") return control.handleUnblock(request, scoped);
            break;
        }
        case "schedules": {
            const id = segments[2];
            if (method === "GET" && !id) return control.handleScheduleList(scoped);
            if (method === "POST" && !id) return control.handleScheduleCreate(request, scoped);
            if (method === "DELETE" && id) return control.handleScheduleCancel(id, scoped);
            break;
        }
        case "services":
            if (method === "GET") return devices.handleServiceSeeds(scoped);
            break;
        case "alerts": {
            const id = segments[2];
            if (method === "GET" && !id) return alerts.handleAlertList(scoped);
            if (id && method === "POST" && segments[3] === "dismiss") return alerts.handleAlertDismiss(id, scoped);
            if (id && method === "POST" && segments[3] === "ack") return alerts.handleAlertAck(id, scoped);
            break;
        }
        case "audit":
            if (method === "GET") return system.handleAudit(request, scoped);
            break;
        case "announcements": {
            const id = segments[2];
            // Reads are viewer-level (the GET rule above); posting and
            // removing are admin acts — the medium is broadcast to
            // everyone, so only admins may speak through it. minRoleFor's
            // default admin rule covers POST/DELETE without a special case.
            if (method === "GET" && !id) return announcements.handleAnnouncementList(scoped);
            if (method === "POST" && !id) return announcements.handleAnnouncementCreate(request, scoped);
            if (method === "DELETE" && id && !segments[3]) return announcements.handleAnnouncementDelete(id, scoped);
            break;
        }
        case "office": {
            const sub = segments[2];
            if (method === "GET" && sub === "resources" && !segments[3]) return office.handleOfficeResources(scoped);
            if (method === "POST" && sub === "probe" && !segments[3]) return office.handleOfficeProbe(request, scoped);
            break;
        }
        case "zkteco": {
            const sub = segments[2];
            if (method === "GET" && !sub) return zkteco.handleZKTecoStatus(scoped);
            if (sub === "devices") {
                const id = segments[3];
                if (!id && method === "GET") return zkteco.handleZKTecoDeviceList(scoped);
                if (!id && method === "POST") return zkteco.handleZKTecoDeviceCreate(request, scoped);
                if (id && method === "DELETE" && !segments[4]) return zkteco.handleZKTecoDeviceRemove(id, scoped);
                if (id && method === "GET" && segments[4] === "events" && segments[5] === "export") return zkteco.handleZKTecoDeviceEventsExport(id, request, scoped);
                if (id && method === "GET" && segments[4] === "events") return zkteco.handleZKTecoDeviceEvents(id, request, scoped);
                if (id && method === "POST" && segments[4] === "test") return zkteco.handleZKTecoDeviceTest(id, scoped);
            }
            break;
        }
    }

    throw new HttpError(404, "not_found", `no API route for ${method} /api/${segments.slice(1).join("/")}`);
}

const ASSET_TYPES: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
};

// Static assets live in web/public (bun build outputs public/dist there).
const PUBLIC_DIR = desktopKey ? join(import.meta.dir, "public") : join(import.meta.dir, "..", "..", "public");

async function serveStatic(pathname: string): Promise<Response> {
    const requested = pathname === "/" ? "/index.html" : pathname;
    // Never allow traversal outside PUBLIC_DIR.
    const safePath = resolve(PUBLIC_DIR, `.${requested}`);
    if (!safePath.startsWith(PUBLIC_DIR)) return new Response("forbidden", { status: 403 });

    const file = Bun.file(safePath);
    if (await file.exists()) {
        return new Response(file, { headers: { "Content-Type": ASSET_TYPES[extname(safePath)] ?? "application/octet-stream" } });
    }
    // SPA fallback: any unknown path serves the app shell.
    const shell = Bun.file(join(PUBLIC_DIR, "index.html"));
    if (await shell.exists()) return new Response(shell, { headers: { "Content-Type": ASSET_TYPES[".html"] } });
    return new Response("dashboard not built — run `bun run build:web`", { status: 503, headers: { "Content-Type": "text/plain" } });
}

const { ctx, bootstrapped } = await buildContext();

export const server = Bun.serve({
    port: desktopKey ? 0 : ctx.config.port,
    hostname: desktopKey ? "127.0.0.1" : undefined,
    fetch(request, server) {
        const url = new URL(request.url);
        if (desktopKey) {
            const host = `127.0.0.1:${server.port}`;
            const origin = request.headers.get("Origin");
            if (request.headers.get("Host") !== host || (origin && origin !== `http://${host}`)) {
                return new Response("Forbidden", { status: 403 });
            }
        }
        if (url.pathname === "/api/v1/ws") {
            // Live-update socket. Browsers cannot set headers on a WebSocket
            // handshake, so the session token arrives in the query string —
            // the same contract the old /api/events SSE stream had.
            const token = url.searchParams.get("token");
            const session = ctx.auth.validate(token);
            if (!token || !session) return new Response("unauthorized", { status: 401 });
            const upgraded = server.upgrade(request, {
                data: { sessionHash: tokenHash(token), expiresAtMs: session.expiresAtMs },
            });
            if (!upgraded) return new Response("upgrade failed", { status: 500 });
            return; // Bun completes the 101 Switching Protocols
        }
        // Obtain the peer before v1 constructs a new Request. Forwarded
        // headers from directly connected clients are not authenticated.
        const requestCtx = request.method === "POST"
            ? { ...ctx, peer: server.requestIP(request)?.address }
            : ctx;
        if (url.pathname.startsWith("/api/v1/")) {
            // Versioned surface: zod body schemas + { data } envelope, on
            // top of the routing/auth/RBAC below.
            return v1Dispatch(request, requestCtx, apiRoute).catch(toErrorResponse);
        }
        if (url.pathname.startsWith("/api/")) {
            return apiRoute(request, requestCtx).catch(toErrorResponse);
        }
        return serveStatic(url.pathname).catch((error) => {
            console.error("[static]", error);
            return new Response("internal error", { status: 500 });
        });
    },
    websocket: {
        // Type-only marker declaring the shape of ws.data (Bun's TS
        // limitation #26242); real per-connection data comes from upgrade().
        data: {} as WsConnectionData,
        open(ws) {
            ctx.hub.add(ws);
        },
        message() {
            // Push-only surface: dashboard clients never send app messages.
        },
        close(ws) {
            ctx.hub.remove(ws);
        },
    },
});

console.log(`[portwatch] dashboard http://localhost:${server.port}`);
if (ctx.engine.configured) {
    console.log(`[portwatch] engine command API ${ctx.config.engineUrl}`);
} else {
    console.warn(
        "[portwatch] engine NOT configured — set HOMELAN_ENGINE_URL and HOMELAN_ENGINE_TOKEN (>=16 chars); scanning and watch will fail until then",
    );
}
// Adopt the engine's resident watch state (it survives dashboard restarts);
// the bridge then polls it and folds new scans into the store.
ctx.watch.attach();
// Start the DNS query-log mirror loop. It no-ops while no DNS instance is
// configured (one may be configured later at runtime) and retries honestly
// while one is unreachable.
ctx.dnsIngest.start();
// Policy reconcile timer: no-ops while no DNS instance is configured or write
// control is off; the manual sync endpoint is never gated.
ctx.dnsPolicyEngine.start();
// Start the traffic-flow mirror loop (commit U). It no-ops while the engine
// is unconfigured and only ingests flows while an actual capture is running.
ctx.flowIngest.start();
// Start the security loop (commit Y). The engine section no-ops while the
// engine is unconfigured; the DNS and suspicious-service sections read local
// SQLite and always run.
ctx.securityLoop.start();
if (ctx.dnsManager.configured) {
    console.log(`[portwatch] DNS query-log mirror active (retention ${ctx.config.dnsQueryRetentionDays} day(s))`);
    console.log(
        `[portwatch] DNS policy reconcile every ${ctx.config.dnsPolicySyncIntervalSeconds}s ` +
            `(write control ${ctx.dnsManager.safeConfig()?.enableWriteControl ? "enabled" : "DISABLED — sync will report skipped"})`,
    );
}
if (desktopKey) {
    // Parent observes only this readiness line. Its stdin pipe closes even
    // if the webview process crashes, so no local service is left behind.
    process.stdin.on("end", () => process.exit(0));
    process.stdin.resume();
    console.log(`HOMELAN_READY ${server.port} ${ctx.desktopSetup ? "setup" : "login"}`);
} else if (bootstrapped) {
    if (ctx.config.adminPasswordGenerated) {
        console.log("[portwatch] initial admin password saved in the data directory as initial-admin-password (0600). Store it securely and remove the file.");
    } else {
        console.log("[portwatch] created initial admin user 'admin' (password from PORTWATCH_ADMIN_PASSWORD)");
    }
} else {
    console.log("[portwatch] users already exist; PORTWATCH_ADMIN_PASSWORD ignored — the database is authoritative");
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
        // Detach the bridge only: the engine's watch is resident and must
        // outlive the dashboard (the old CLI process did not).
        ctx.watch.detach();
        ctx.dnsIngest.stop(); // the mirror loop is dashboard-local
        ctx.dnsPolicyEngine.stop(); // likewise the reconcile timer
        ctx.flowIngest.stop(); // likewise the flow-mirror loop
        ctx.securityLoop.stop(); // likewise the security loop
        ctx.hub.stop(); // close live sockets with a proper 1001 first
        server.stop(true);
        process.exit(0);
    });
}
