import type { RouterConfig } from "../../shared/types";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse, parseBody } from "./http";

const PROVIDERS = new Set(["openwrt", "tplink"]);

/** Sanity bounds for an operator-supplied router password in a diagnostics run. */
function validatedPassword(value: unknown): string | undefined {
    if (value === undefined || value === null) return undefined;
    if (typeof value !== "string" || value.length > 128) badRequest("password must be a string of at most 128 characters");
    return value;
}

/** GET /api/router — status (includes the credential-free config view). */
export function handleRouterStatus(ctx: AppContext): Response {
    return jsonResponse(ctx.routerManager.status());
}

/** PUT /api/router — save provider configuration (credentials included). */
export async function handleRouterSave(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const provider = typeof body.provider === "string" ? body.provider : "";
    if (!PROVIDERS.has(provider)) badRequest(`provider must be one of: ${[...PROVIDERS].join(", ")}`);

    const baseUrl = typeof body.baseUrl === "string" ? body.baseUrl.trim() : "";
    if (!/^https?:\/\/(?!.*@)[\w.-]+(?::\d+)?\/?$/.test(baseUrl)) badRequest("baseUrl must be an http(s) URL without embedded credentials");

    const username = typeof body.username === "string" ? body.username.trim() : "";
    if (!username) badRequest("username is required");

    // Password never echoed back; absent means "keep the stored one".
    const password = typeof body.password === "string" && body.password !== "" ? body.password : undefined;

    const config: RouterConfig = {
        provider: provider as RouterConfig["provider"],
        baseUrl,
        username,
        ...(password !== undefined ? { password } : {}),
        enableFirewallControl: body.enableFirewallControl === true,
    };
    ctx.routerManager.saveConfig(config);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "router_config_save",
        detail: `provider=${config.provider} baseUrl=${baseUrl} firewallControl=${config.enableFirewallControl}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(ctx.routerManager.status());
}

/** POST /api/router/test — connect + capability detection, never throws. */
export async function handleRouterTest(ctx: AppContext): Promise<Response> {
    const result = await ctx.routerManager.testConnection();
    // Unreachable routers come back as ok=false with the reason in status.message
    // (a 200 here is a *status report*, not a claim of connectivity).
    return jsonResponse(result);
}

/** DELETE /api/router — remove stored configuration. */
export function handleRouterClear(ctx: AppContext): Response {
    ctx.routerManager.clearConfig();
    const entry = ctx.audit.append({ actor: actorOf(ctx), action: "router_config_clear", detail: "stored router configuration removed", result: "ok" });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(ctx.routerManager.status());
}

/** GET /api/router/clients — clients as seen by the router (if supported). */
export async function handleRouterClients(ctx: AppContext): Promise<Response> {
    if (!ctx.routerManager.configured) throw new HttpError(409, "conflict", "no router configured");
    return jsonResponse({ clients: await ctx.routerManager.getClients() });
}

/**
 * POST /api/router/diagnostics — ordered verification report for providers
 * that implement it (TP-Link). An optional password enables the encrypted
 * handshake + authenticated read probes; it is used in-memory by the provider
 * and never stored, echoed, or audited.
 */
export async function handleRouterDiagnostics(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const password = validatedPassword(body.password);
    if (!ctx.routerManager.configured) throw new HttpError(409, "conflict", "no router configured");

    const report = await ctx.routerManager.diagnostics(password ? { password } : undefined);

    // Audit the run WITHOUT any credential material — outcome counts only.
    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "router_diagnostics",
        detail: `provider=${report.providerId} authAttempted=${Boolean(password)} verified=${report.summary.verified} needsTesting=${report.summary.needsTesting} unsupported=${report.summary.unsupported} errors=${report.summary.errors}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(report);
}

/**
 * POST /api/router/sync-clients — fetch the router's client list and merge it
 * into the device store (additive enrichment only; never marks devices offline).
 */
export async function handleRouterSyncClients(ctx: AppContext): Promise<Response> {
    if (!ctx.routerManager.configured) throw new HttpError(409, "conflict", "no router configured");
    const clients = await ctx.routerManager.getClients();
    const merged = ctx.store.mergeRouterClients(clients);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "router_client_sync",
        detail: `source=router added=${merged.added} enriched=${merged.enriched} totalSeen=${clients.length}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse({ ...merged, clients });
}

/** GET /api/bandwidth?client= — traffic samples; honest "unsupported" when absent. */
export async function handleBandwidth(request: Request, ctx: AppContext): Promise<Response> {
    const clientIp = new URL(request.url).searchParams.get("client") ?? undefined;
    return jsonResponse({ samples: await ctx.routerManager.getTraffic(clientIp ? { ip: clientIp } : null) });
}

// ---------------------------------------------------------------------------
// Router write path (Phase 6 commit AD): preview → approve → apply, with
// read-back verification and rollback. Admin-only (minRoleFor falls router
// writes through to admin); every step is audited by the service itself.
// ---------------------------------------------------------------------------

/** GET /api/router/writes — honest gate state (no credentials, no secrets). */
export function handleWriteGate(ctx: AppContext): Response {
    return jsonResponse(ctx.routerWrites.gateState());
}

/** POST /api/router/writes/preview — stages a change; executes nothing. */
export async function handleWritePreview(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    return jsonResponse(ctx.routerWrites.preview(actorOf(ctx), { ip: body.ip, action: body.action }));
}

/** POST /api/router/writes/approve — explicit approval of a previewed token. */
export async function handleWriteApprove(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    if (body.approve !== true) badRequest("approve must be true — approval is an explicit act, never implicit");
    return jsonResponse(ctx.routerWrites.approve(actorOf(ctx), body.token));
}

/**
 * POST /api/router/writes/apply — executes an approved change, verifies it
 * against the router's read-back, and rolls back on contradiction. Always
 * answers 200 with the honest outcome (executed/verified/rollback); failures
 * are part of the report, not a transport error.
 */
export async function handleWriteApply(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    return jsonResponse(await ctx.routerWrites.apply(actorOf(ctx), body.token));
}