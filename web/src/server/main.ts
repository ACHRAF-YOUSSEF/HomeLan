import type { Database } from "bun:sqlite";
import { extname, join, resolve } from "node:path";
import { loadConfig } from "./config";
import { AuthService } from "./auth";
import { EventHub } from "./sse";
import { openDatabase } from "../db/index";
import { BUNDLED_MIGRATIONS_DIR, runMigrations } from "../db/migrations";
import { importJsonState } from "../db/importer";
import { AuditRepo, DeviceRepo, GroupRepo, ScanRepo } from "../db/repos";
import { DeviceStore } from "../services/device-store";
import { RustCli } from "../services/rust-cli";
import { WatchManager } from "../services/watch-manager";
import { RouterManager } from "../services/router-manager";
import { ControlService } from "../services/control-service";
import { ScheduleStore } from "../services/scheduler";
import type { ScheduledAction } from "../shared/types";
import type { AppContext } from "./routes/context";
import { requireAuth } from "./routes/context";
import { HttpError, toErrorResponse } from "./routes/http";
import * as system from "./routes/system-routes";
import * as scan from "./routes/scan-routes";
import * as devices from "./routes/device-routes";
import * as router from "./routes/router-routes";
import * as control from "./routes/control-routes";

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

function buildContext(): AppContext {
    const config = loadConfig();

    const db = openAuthoritativeStore(config.dataDir);
    const store = new DeviceStore(undefined, { devices: new DeviceRepo(db), scans: new ScanRepo(db) });
    const groups = new GroupRepo(db);
    const scans = new ScanRepo(db);
    const cli = new RustCli(config.rustBin);
    const hub = new EventHub();
    const auth = new AuthService(config.adminPassword);
    const audit = new AuditRepo(db);

    const watch = new WatchManager({
        cli,
        store,
        broadcast: (type, payload) => hub.broadcast(type as never, payload),
        historyPath: config.historyPath,
    });

    const routerManager = new RouterManager(join(config.dataDir, "router.json"), (status) => hub.broadcast("router_status", status));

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

    return { config, cli, store, groups, scans, audit, hub, auth, watch, routerManager, control, schedules };
}

// Gateway IP is refreshed on every info/discover call so it can never be blocked.
let lastGatewayIp: string | null = null;
async function refreshGateway(ctx: AppContext): Promise<void> {
    try {
        const info = await ctx.cli.info();
        if (info.gateway?.address) lastGatewayIp = info.gateway.address;
    } catch {
        // CLI unavailable: keep the previous value rather than unprotecting.
    }
}

async function apiRoute(request: Request, ctx: AppContext): Promise<Response> {
    const url = new URL(request.url);
    const segments = url.pathname.split("/").filter(Boolean); // ["api", ...]
    const method = request.method.toUpperCase();

    // --- public endpoints -------------------------------------------------
    if (method === "POST" && segments[1] === "login") return system.handleLogin(request, ctx);
    if (method === "GET" && segments[1] === "health") return system.handleHealth(ctx);
    if (method === "GET" && segments[1] === "events") {
        // EventSource cannot set headers; the token arrives in the query string.
        return system.handleEvents(request, ctx);
    }
    if (method === "GET" && segments[1] === "auth" && segments[2] === "check") {
        // Validity probe: must answer `{authenticated:false}` for revoked/expired
        // tokens instead of 401ing, so clients can distinguish session state.
        return system.handleAuthCheck(request, ctx);
    }

    // --- authenticated endpoints -------------------------------------------
    requireAuth(ctx, request);

    const [, resource] = segments; // segments[0] === "api"
    switch (resource) {
        case "logout":
            if (method === "POST") return system.handleLogout(request, ctx);
            break;
        case "info":
            if (method === "GET") {
                void refreshGateway(ctx); // fire-and-forget: keep gateway protection fresh
                return scan.handleInfo(ctx);
            }
            break;
        case "discover":
            if (method === "POST") return scan.handleDiscover(request, ctx);
            break;
        case "ports":
            if (method === "POST") return scan.handlePorts(request, ctx);
            break;
        case "history":
            if (method === "GET") return scan.handleHistory(request, ctx);
            break;
        case "watch": {
            const action = segments[2];
            if (method === "GET" && !action) return scan.handleWatchStatus(ctx);
            if (method === "POST" && action && ["start", "pause", "resume", "stop"].includes(action)) {
                return scan.handleWatchAction(action, request, ctx);
            }
            break;
        }
        case "devices": {
            const ip = segments[2];
            if (method === "GET" && !ip) return devices.handleDeviceList(ctx);
            if (ip) {
                if (method === "GET") return devices.handleDeviceGet(ip, ctx);
                if (method === "PATCH") return devices.handleDevicePatch(ip, request, ctx);
            }
            break;
        }
        case "groups": {
            const id = segments[2];
            if (method === "POST" && !id) return devices.handleGroupCreate(request, ctx);
            if (id) {
                if (method === "DELETE" && segments[3] !== "members") return devices.handleGroupDelete(id, ctx);
                if (method === "POST" && segments[3] === "members") return devices.handleGroupAddMember(id, request, ctx);
                if (method === "DELETE" && segments[3] === "members") return devices.handleGroupRemoveMember(id, request, ctx);
            }
            break;
        }
        case "router": {
            const sub = segments[2];
            if (method === "GET" && !sub) return router.handleRouterStatus(ctx);
            if (method === "PUT" && !sub) return router.handleRouterSave(request, ctx);
            if (method === "DELETE" && !sub) return router.handleRouterClear(ctx);
            if (method === "POST" && sub === "test") return router.handleRouterTest(ctx);
            if (method === "GET" && sub === "clients") return router.handleRouterClients(ctx);
            if (method === "POST" && sub === "diagnostics") return router.handleRouterDiagnostics(request, ctx);
            if (method === "POST" && sub === "sync-clients") return router.handleRouterSyncClients(ctx);
            break;
        }
        case "bandwidth":
            if (method === "GET") return router.handleBandwidth(request, ctx);
            break;
        case "control": {
            const action = segments[2];
            if (method === "POST" && action === "block") return control.handleBlock(request, ctx);
            if (method === "POST" && action === "unblock") return control.handleUnblock(request, ctx);
            break;
        }
        case "schedules": {
            const id = segments[2];
            if (method === "GET" && !id) return control.handleScheduleList(ctx);
            if (method === "POST" && !id) return control.handleScheduleCreate(request, ctx);
            if (method === "DELETE" && id) return control.handleScheduleCancel(id, ctx);
            break;
        }
        case "audit":
            if (method === "GET") return system.handleAudit(request, ctx);
            break;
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
const PUBLIC_DIR = join(import.meta.dir, "..", "..", "public");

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

const ctx = buildContext();

export const server = Bun.serve({
    port: ctx.config.port,
    fetch(request) {
        const url = new URL(request.url);
        if (url.pathname.startsWith("/api/")) {
            return apiRoute(request, ctx).catch(toErrorResponse);
        }
        return serveStatic(url.pathname).catch((error) => {
            console.error("[static]", error);
            return new Response("internal error", { status: 500 });
        });
    },
});

console.log(`[portwatch] dashboard http://localhost:${server.port}`);
if (ctx.config.adminPasswordGenerated) {
    console.log(`[portwatch] admin password (generated, not stored): ${ctx.config.adminPassword}`);
} else {
    console.log("[portwatch] admin password loaded from PORTWATCH_ADMIN_PASSWORD");
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
        ctx.watch.stop();
        server.stop(true);
        process.exit(0);
    });
}