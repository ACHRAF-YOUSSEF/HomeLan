import type { LoginResponse } from "../../shared/types";
import type { AuthSession } from "../auth";
import type { AppContext } from "./context";
import { bearerToken, clientKey } from "./context";
import { HttpError, jsonResponse, parseBody, requireString } from "./http";

/**
 * POST /api/login — rate-limited; returns a bearer token.
 *
 * The body is `{username?, password}`: omitting the username keeps the
 * original single-password dashboard flow working (it targets the admin
 * account), while an explicit username enables multi-user RBAC logins.
 */
export async function handleLogin(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const password = requireString(body, "password");
    const username = body.username === undefined ? "admin" : requireString(body, "username");
    const session = await ctx.auth.login(clientKey(request), username, password);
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

/**
 * GET /api/auth/check — is the presented token still valid? Answers
 * `{authenticated:false}` (never 401) for revoked/expired tokens so clients
 * can distinguish session state; when valid, reports who the caller is.
 */
export function handleAuthCheck(session: AuthSession | null): Response {
    return jsonResponse({
        authenticated: session !== null,
        username: session?.username ?? null,
        role: session?.role ?? null,
    });
}

/** GET /api/health — process + engine reachability signal. */
export async function handleHealth(ctx: AppContext): Promise<Response> {
    // Engine state is reported, not probed: a missing engine is not unhealthy
    // per se, but it tells the UI that scanning will fail.
    return jsonResponse({
        ok: true,
        uptimeSec: Math.round(process.uptime()),
        engineConfigured: ctx.engine.configured,
        engineUrl: ctx.config.engineUrl,
        watchPhase: ctx.watch.status().phase,
        routerConfigured: ctx.routerManager.configured,
        deviceCount: ctx.store.list().length,
    });
}

/** GET /api/events — SSE stream; the caller's session was resolved in main.ts. */
export function handleEvents(ctx: AppContext): Response {
    return ctx.hub.subscribe();
}

/** GET /api/audit?limit=N — newest entries first (auth required). */
export function handleAudit(request: Request, ctx: AppContext): Response {
    const limit = Math.min(Math.max(Number(new URL(request.url).searchParams.get("limit") ?? 200) || 200, 1), 2000);
    return jsonResponse({ entries: ctx.audit.readTail(limit) });
}