import type { DnsConfig } from "../../shared/types";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse, parseBody } from "./http";

const PROVIDERS = new Set(["adguard"]);

/** GET /api/dns — status (includes the credential-free config view). */
export function handleDnsStatus(ctx: AppContext): Response {
    return jsonResponse(ctx.dnsManager.status());
}

/** PUT /api/dns — save provider configuration (credentials included). */
export async function handleDnsSave(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const provider = typeof body.provider === "string" ? body.provider : "";
    if (!PROVIDERS.has(provider)) badRequest(`provider must be one of: ${[...PROVIDERS].join(", ")}`);

    const baseUrl = typeof body.baseUrl === "string" ? body.baseUrl.trim() : "";
    if (!/^https?:\/\/(?!.*@)[\w.-]+(?::\d+)?\/?$/.test(baseUrl)) badRequest("baseUrl must be an http(s) URL without embedded credentials");

    const username = typeof body.username === "string" ? body.username.trim() : "";
    if (!username) badRequest("username is required");

    // Password never echoed back; absent means "keep the stored one".
    const password = typeof body.password === "string" && body.password !== "" ? body.password : undefined;

    const config: DnsConfig = {
        provider: provider as DnsConfig["provider"],
        baseUrl,
        username,
        ...(password !== undefined ? { password } : {}),
        enableWriteControl: body.enableWriteControl === true,
    };
    ctx.dnsManager.saveConfig(config);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "dns_config_save",
        detail: `provider=${config.provider} baseUrl=${baseUrl} writeControl=${config.enableWriteControl}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(ctx.dnsManager.status());
}

/** POST /api/dns/test — connect + capability detection, never throws. */
export async function handleDnsTest(ctx: AppContext): Promise<Response> {
    const result = await ctx.dnsManager.testConnection();
    // An unreachable instance comes back as ok=false with the reason in
    // status.message (a 200 here is a *status report*, not a connectivity claim).
    return jsonResponse(result);
}

/** DELETE /api/dns — remove stored configuration. */
export function handleDnsClear(ctx: AppContext): Response {
    ctx.dnsManager.clearConfig();
    const entry = ctx.audit.append({ actor: actorOf(ctx), action: "dns_config_clear", detail: "stored DNS configuration removed", result: "ok" });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(ctx.dnsManager.status());
}

/** GET /api/dns/querylog — recent queries as seen by the DNS instance. */
export async function handleDnsQueryLog(request: Request, ctx: AppContext): Promise<Response> {
    if (!ctx.dnsManager.configured) throw new HttpError(409, "conflict", "no DNS provider configured");
    const params = new URL(request.url).searchParams;
    const options = {
        limit: validatedLimit(params.get("limit")),
        olderThan: validatedCursor(params.get("older_than")),
        search: validatedSearch(params.get("search")),
        reasons: validatedReasons(params.getAll("reason")),
    };
    return jsonResponse({ entries: await ctx.dnsManager.getQueryLog(options) });
}

/** GET /api/dns/clients — persistent clients of the DNS instance. */
export async function handleDnsClients(ctx: AppContext): Promise<Response> {
    if (!ctx.dnsManager.configured) throw new HttpError(409, "conflict", "no DNS provider configured");
    return jsonResponse({ clients: await ctx.dnsManager.getClients() });
}

/** GET /api/dns/filtering — blocklists, allowlists, and user rules. */
export async function handleDnsFiltering(ctx: AppContext): Promise<Response> {
    if (!ctx.dnsManager.configured) throw new HttpError(409, "conflict", "no DNS provider configured");
    return jsonResponse(await ctx.dnsManager.getFilteringStatus());
}

/** GET /api/dns/rewrites — local DNS records. */
export async function handleDnsRewrites(ctx: AppContext): Promise<Response> {
    if (!ctx.dnsManager.configured) throw new HttpError(409, "conflict", "no DNS provider configured");
    return jsonResponse(await ctx.dnsManager.getRewrites());
}

/** GET /api/dns/access-list — who may/may not use the DNS, blocked hosts. */
export async function handleDnsAccessList(ctx: AppContext): Promise<Response> {
    if (!ctx.dnsManager.configured) throw new HttpError(409, "conflict", "no DNS provider configured");
    return jsonResponse(await ctx.dnsManager.getAccessList());
}

// ---------------------------------------------------------------------------
// Query-log parameter validation (defence in depth; the provider clamps too)
// ---------------------------------------------------------------------------

function validatedLimit(value: string | null): number {
    if (value === null) return 100;
    if (!/^\d{1,4}$/.test(value.trim())) badRequest("limit must be a positive integer");
    const limit = Number(value.trim());
    if (limit < 1 || limit > 5000) badRequest("limit must be between 1 and 5000");
    return limit;
}

function validatedCursor(value: string | null): string | null {
    if (value === null || value.trim() === "") return null;
    const trimmed = value.trim();
    if (Number.isNaN(Date.parse(trimmed))) badRequest("older_than must be an ISO timestamp");
    if (trimmed.length > 64) badRequest("older_than is too long");
    return trimmed;
}

function validatedSearch(value: string | null): string | null {
    if (value === null || value.trim() === "") return null;
    const trimmed = value.trim();
    if (trimmed.length > 256) badRequest("search must be at most 256 characters");
    return trimmed;
}

function validatedReasons(values: string[]): string[] {
    if (values.length > 16) badRequest("at most 16 reason filters per request");
    return values.map((value) => {
        const trimmed = value.trim();
        if (trimmed === "" || trimmed.length > 64) badRequest("each reason must be 1-64 characters");
        return trimmed;
    });
}