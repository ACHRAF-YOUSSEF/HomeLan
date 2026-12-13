import type { DnsConfig, DnsProfileSpec, PolicyAssignmentInput } from "../../shared/types";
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

/** Upper bound on coverage rows (a LAN's client count, not a paginated log). */
const COVERAGE_CLIENT_LIMIT = 500;

/**
 * GET /api/dns/coverage — per-client query volume for a window (audit §16.6:
 * clients' actual use of Homelan DNS is verified before policies claim
 * effect). Reads Homelan's own mirror only — never a live probe — so stored
 * history stays honest while the instance is unreachable, and an unconfigured
 * instance is not an error: the mirror outlives the configuration. Devices
 * absent from the result did not use this DNS in the window at all.
 */
export function handleDnsCoverage(request: Request, ctx: AppContext): Response {
    const params = new URL(request.url).searchParams;
    const hours = validatedHours(params.get("hours"));
    const sinceIso = new Date(Date.now() - hours * 3_600_000).toISOString();
    return jsonResponse({
        coverage: ctx.dnsQueries.coverage({ sinceIso, limit: COVERAGE_CLIENT_LIMIT }),
        windowHours: hours,
        retentionDays: ctx.config.dnsQueryRetentionDays,
    });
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
// DNS policies (commit Q): SQLite is authoritative; the engine reconciles
// onto the DNS instance. Mutations never auto-sync — the timer converges,
// and POST /api/dns/policies/sync triggers an immediate (ungated) run whose
// report says honestly what happened.
// ---------------------------------------------------------------------------

/** GET /api/dns/policies — all policies + the revision counter + sync state. */
export function handlePolicyList(ctx: AppContext): Response {
    return jsonResponse({
        policies: ctx.dnsPolicies.list(),
        revision: ctx.dnsPolicies.currentRevision(),
        syncState: ctx.dnsPolicyEngine.syncStateSnapshot(),
    });
}

/** POST /api/dns/policies — create a dns_profile policy. */
export async function handlePolicyCreate(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const kind = body.kind === undefined ? "dns_profile" : body.kind;
    if (kind !== "dns_profile") {
        // schedule/restriction are reserved by the audit's schema (§12) but
        // have no engine yet — an explicit 501, never a silent no-op.
        throw new HttpError(501, "unsupported_operation", `policy kind '${String(kind)}' is not enforced yet; only 'dns_profile' is`);
    }
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) badRequest("name is required");
    const spec = validatedSpec(body.spec);
    const assignments = validatedAssignments(body.assignments);
    const actor = actorOf(ctx);

    const policy = repoCall(() => ctx.dnsPolicies.create({ kind: "dns_profile", name, spec, createdBy: actor, assignments }, actor));
    const entry = ctx.audit.append({
        actor,
        action: "dns_policy_create",
        detail: `name='${name}' blocks=${spec.blockDomains.length} allows=${spec.allowDomains.length} assignments=${assignments.length}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("dns_policies_changed", undefined);
    return jsonResponse(policy, 201);
}

/** GET /api/dns/policies/:id — one policy with its assignments. */
export function handlePolicyGet(id: string, ctx: AppContext): Response {
    const policy = ctx.dnsPolicies.get(id);
    if (!policy) throw new HttpError(404, "not_found", "policy not found");
    return jsonResponse(policy);
}

/** PUT /api/dns/policies/:id — partial update (name / spec / assignments). */
export async function handlePolicyUpdate(id: string, request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    if (body.kind !== undefined) badRequest("kind is immutable — policies are dns_profile-only until their engines exist");

    const patch: { name?: string; spec?: DnsProfileSpec; assignments?: PolicyAssignmentInput[] } = {};
    if (body.name !== undefined) {
        if (typeof body.name !== "string") badRequest("name must be a string");
        patch.name = body.name;
    }
    if (body.spec !== undefined) patch.spec = validatedSpec(body.spec);
    if (body.assignments !== undefined) patch.assignments = validatedAssignments(body.assignments);

    const actor = actorOf(ctx);
    const policy = repoCall(() => ctx.dnsPolicies.update(id, patch, actor));
    if (!policy) throw new HttpError(404, "not_found", "policy not found");

    const entry = ctx.audit.append({
        actor,
        action: "dns_policy_update",
        detail: `policy=${id} fields=${Object.keys(patch).join(",") || "(none)"}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("dns_policies_changed", undefined);
    return jsonResponse(policy);
}

/** DELETE /api/dns/policies/:id — remove a policy (history outlives it). */
export function handlePolicyDelete(id: string, ctx: AppContext): Response {
    const actor = actorOf(ctx);
    const removed = repoCall(() => ctx.dnsPolicies.remove(id, actor));
    if (!removed) throw new HttpError(404, "not_found", "policy not found");

    const entry = ctx.audit.append({ actor, action: "dns_policy_delete", detail: `policy=${id}`, result: "ok" });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("dns_policies_changed", undefined);
    return jsonResponse({ removed: true });
}

/** GET /api/dns/policies/:id/history — the policy's change trail. */
export function handlePolicyHistory(id: string, ctx: AppContext): Response {
    const history = ctx.dnsPolicies.historyFor(id);
    if (history.length === 0 && !ctx.dnsPolicies.get(id)) throw new HttpError(404, "not_found", "policy not found");
    return jsonResponse({ history });
}

/** GET /api/dns/policies/preview — effective per-device sets (DB only). */
export function handlePolicyPreview(ctx: AppContext): Response {
    return jsonResponse({ preview: ctx.dnsPolicyEngine.preview() });
}

/** POST /api/dns/policies/sync — immediate reconciliation; never gated. */
export async function handlePolicySync(ctx: AppContext): Promise<Response> {
    const report = await ctx.dnsPolicyEngine.reconcile();
    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "dns_policy_sync",
        detail: `outcome=${report.outcome} changed=${report.changed} revision=${report.revision} rules=${report.rules} clients=${report.clients}${report.error !== null ? ` error=${report.error}` : ""}`,
        result: report.ok ? "ok" : "error",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("dns_policies_changed", undefined);
    return jsonResponse(report);
}

// ---------------------------------------------------------------------------
// Policy input validation (house style: manual, explicit, never silent)
// ---------------------------------------------------------------------------

const MAX_DOMAINS_PER_LIST = 100;
const MAX_ASSIGNMENTS = 64;
/**
 * Bare domains only (commit Q): the engine generates the AdGuard rule
 * syntax itself, so full syntax (`||`, `@@`, `^`, `$client=`) is rejected
 * here rather than half-understood.
 */
const BARE_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Maps repository rejections (unknown targets, duplicates) onto 400s. */
function repoCall<T>(fn: () => T): T {
    try {
        return fn();
    } catch (error) {
        if (error instanceof HttpError) throw error;
        badRequest(error instanceof Error ? error.message : String(error));
    }
}

function validatedDomain(value: unknown, field: string): string {
    if (typeof value !== "string") badRequest(`${field} entries must be strings`);
    const domain = value.trim().toLowerCase();
    if (domain.length === 0 || domain.length > 253 || !BARE_DOMAIN_RE.test(domain)) {
        badRequest(`${field}: '${String(value).slice(0, 64)}' is not a bare domain (no AdGuard rule syntax)`);
    }
    return domain;
}

function dedupeDomains(values: unknown[], field: string): string[] {
    if (values.length > MAX_DOMAINS_PER_LIST) badRequest(`${field} is limited to ${MAX_DOMAINS_PER_LIST} domains per policy`);
    return [...new Set(values.map((value) => validatedDomain(value, field)))];
}

function validatedSpec(value: unknown): DnsProfileSpec {
    if (typeof value !== "object" || value === null || Array.isArray(value)) badRequest("spec must be an object with blockDomains and allowDomains");
    const { blockDomains, allowDomains } = value as Record<string, unknown>;
    if (!Array.isArray(blockDomains) || !Array.isArray(allowDomains)) badRequest("spec requires blockDomains and allowDomains arrays");
    const block = dedupeDomains(blockDomains, "blockDomains");
    const allow = dedupeDomains(allowDomains, "allowDomains");
    const overlap = block.filter((domain) => allow.includes(domain));
    if (overlap.length > 0) badRequest(`a domain cannot appear in both lists: ${overlap.join(", ")}`);
    return { blockDomains: block, allowDomains: allow };
}

function validatedTimestamp(value: unknown, field: string): string | null {
    if (value === undefined || value === null) return null;
    if (typeof value !== "string" || Number.isNaN(Date.parse(value))) badRequest(`${field} must be an ISO timestamp or null`);
    return value;
}

function validatedAssignments(value: unknown): PolicyAssignmentInput[] {
    if (value === undefined) return [];
    if (!Array.isArray(value)) badRequest("assignments must be an array");
    if (value.length > MAX_ASSIGNMENTS) badRequest(`a policy takes at most ${MAX_ASSIGNMENTS} assignments`);
    return value.map((entry) => {
        if (typeof entry !== "object" || entry === null) badRequest("each assignment must be an object");
        const { targetType, targetId, priority, validFrom, validUntil } = entry as Record<string, unknown>;
        if (targetType !== "device" && targetType !== "group") badRequest("assignment targetType must be 'device' or 'group'");
        if (typeof targetId !== "string" || targetId.trim() === "") badRequest("assignment targetId is required");
        const rawPriority = priority === undefined ? 0 : priority;
        if (typeof rawPriority !== "number" || !Number.isFinite(rawPriority)) badRequest("assignment priority must be a number");
        return {
            targetType,
            targetId: targetId.trim(),
            priority: Math.trunc(rawPriority),
            validFrom: validatedTimestamp(validFrom, "validFrom"),
            validUntil: validatedTimestamp(validUntil, "validUntil"),
        };
    });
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

function validatedHours(value: string | null): number {
    if (value === null) return 24;
    if (!/^\d{1,3}$/.test(value.trim())) badRequest("hours must be a positive integer");
    const hours = Number(value.trim());
    if (hours < 1 || hours > 720) badRequest("hours must be between 1 and 720");
    return hours;
}

function validatedReasons(values: string[]): string[] {
    if (values.length > 16) badRequest("at most 16 reason filters per request");
    return values.map((value) => {
        const trimmed = value.trim();
        if (trimmed === "" || trimmed.length > 64) badRequest("each reason must be 1-64 characters");
        return trimmed;
    });
}