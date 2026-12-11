import type { LoginResponse } from "../../shared/types";
import type { AppContext } from "./context";
import { bearerToken, clientKey } from "./context";
import { HttpError, jsonResponse, parseBody, requireString } from "./http";

/** POST /api/login — rate-limited; returns a bearer token. */
export async function handleLogin(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const password = requireString(body, "password");
    const session = await ctx.auth.login(clientKey(request), password);
    if (!session) {
        throw new HttpError(401, "unauthorized", "invalid credentials (or too many attempts; wait and retry)");
    }
    return jsonResponse(session satisfies LoginResponse);
}

/** POST /api/logout — revokes the presented token (idempotent). */
export async function handleLogout(request: Request, ctx: AppContext): Promise<Response> {
    const token = bearerToken(request);
    if (token) ctx.auth.revoke(token);
    return jsonResponse({ ok: true });
}

/** GET /api/auth/check — is the presented token still valid? */
export function handleAuthCheck(request: Request, ctx: AppContext): Response {
    const valid = ctx.auth.validate(bearerToken(request));
    return jsonResponse({ authenticated: valid });
}

/** GET /api/health — process + CLI reachability signal. */
export async function handleHealth(ctx: AppContext): Promise<Response> {
    // A failed CLI probe is not unhealthy per se, but it tells the UI that
    // scanning will fail, so surface the binary path without spawning.
    return jsonResponse({
        ok: true,
        uptimeSec: Math.round(process.uptime()),
        rustBin: ctx.config.rustBin,
        watchPhase: ctx.watch.status().phase,
        routerConfigured: ctx.routerManager.configured,
        deviceCount: ctx.store.list().length,
    });
}

/** GET /api/events — SSE stream; token arrives as ?token= (EventSource). */
export function handleEvents(request: Request, ctx: AppContext): Response {
    const url = new URL(request.url);
    if (!ctx.auth.validate(url.searchParams.get("token"))) {
        throw new HttpError(401, "unauthorized", "missing or invalid token");
    }
    return ctx.hub.subscribe();
}

/** GET /api/audit?limit=N — newest entries first (auth required). */
export function handleAudit(request: Request, ctx: AppContext): Response {
    const limit = Math.min(Math.max(Number(new URL(request.url).searchParams.get("limit") ?? 200) || 200, 1), 2000);
    return jsonResponse({ entries: ctx.audit.readTail(limit) });
}