import { z } from "zod";
import { DEVICE_CATEGORIES } from "../../shared/types";
import type { AppContext } from "./context";
import { badRequest } from "./http";

/**
 * The versioned API surface. `/api/v1/*` reuses the existing `/api/*`
 * routing, authentication, and per-route RBAC (minRoleFor in main.ts) —
 * requests are rewritten to the unversioned path and forwarded — but adds
 * the two things the legacy surface never had:
 *
 *  1. zod request-body schemas validated at the boundary (strict: unknown
 *     fields are rejected instead of silently ignored), and
 *  2. a consistent success envelope: `{ "data": ... }` on 2xx responses.
 *
 * Errors keep the `{ "error": { code, message } }` shape unchanged, so the
 * frontend's error handling (and its session-clearing rules) work the same
 * on both surfaces. The legacy surface keeps working during the migration
 * window; the dashboard frontend has moved to v1.
 *
 * The engine's own HTTP API stays internal — it is never proxied here.
 */

type RouteHandler = (request: Request, ctx: AppContext) => Promise<Response>;

// Domain syntax, conflicting rules and assignment targets are checked by
// the shared handlers. Validate the wire shape before forwarding the body.
const policyFields = z.object({
    name: z.string(),
    spec: z.object({
        blockDomains: z.array(z.string()),
        allowDomains: z.array(z.string()),
    }).strict(),
    assignments: z.array(z.object({
        targetType: z.enum(["device", "group"]),
        targetId: z.string(),
        priority: z.number().optional(),
        validFrom: z.string().nullish(),
        validUntil: z.string().nullish(),
    }).strict()).optional(),
}).strict();

/**
 * Request-body schemas for every route that carries one, keyed by
 * "METHOD /path" with `:param` placeholders for variable segments. A route
 * absent from this map has no body contract (GETs, idempotent DELETEs,
 * parameterless POSTs) and is forwarded unvalidated — its handler's own
 * checks still apply.
 */
const BODY_SCHEMAS: Record<string, z.ZodType> = {
    "POST /login": z
        .object({
            password: z.string().min(1),
            username: z.string().min(1).optional(),
        })
        .strict(),
    "POST /discover": z
        .object({
            subnet: z.string().nullish(),
            timeout: z.number().nullish(),
        })
        .strict(),
    "POST /ports": z
        .object({
            host: z.string().min(1),
            ports: z.union([z.string(), z.array(z.number().int().min(1).max(65_535))]),
            timeout: z.number().nullish(),
        })
        .strict(),
    "POST /watch/start": z
        .object({
            subnet: z.string().optional(),
            intervalSeconds: z.number().optional(),
            timeout: z.number().optional(),
        })
        .strict(),
    "PATCH /devices/:ip": z
        .object({
            name: z.string().nullable().optional(),
            category: z.enum(DEVICE_CATEGORIES).optional(),
            trusted: z.boolean().optional(),
        })
        .strict(),
    "POST /groups": z.object({ name: z.string() }).strict(),
    "POST /dns/policies": policyFields.extend({ kind: z.string().optional() }),
    "PUT /dns/policies/:id": policyFields.partial(),
    "POST /groups/:id/members": z.object({ ip: z.string() }).strict(),
    "POST /control/block": z
        .object({ ip: z.string(), confirm: z.boolean().optional() })
        .strict(),
    "POST /control/unblock": z
        .object({ ip: z.string(), confirm: z.boolean().optional() })
        .strict(),
    "POST /schedules": z
        .object({
            ip: z.string(),
            action: z.enum(["block", "unblock"]),
            at: z.string(),
        })
        .strict(),
    // Announcements (commit AA): shape here, semantics (audience
    // vocabulary, future expiry) in the handler where the error messages
    // can name the offender.
    "POST /announcements": z
        .object({
            title: z.string(),
            body: z.string(),
            audience: z.array(z.string()).optional(),
            expiresAt: z.string().nullable().optional(),
        })
        .strict(),
    "PUT /router": z
        .object({
            provider: z.enum(["openwrt", "tplink"]),
            baseUrl: z.string(),
            username: z.string(),
            password: z.string().optional(),
            enableFirewallControl: z.boolean().optional(),
        })
        .strict(),
    "POST /router/diagnostics": z.object({ password: z.string().optional() }).strict(),
    // Staged write workflow (commit AD): strict shapes at the boundary; the
    // service re-validates targets, tokens and the gate at apply time.
    "POST /router/writes/preview": z
        .object({ ip: z.string().min(1).max(64), action: z.enum(["block", "unblock"]) })
        .strict(),
    "POST /router/writes/approve": z
        .object({ token: z.string().min(1).max(128), approve: z.boolean() })
        .strict(),
    "POST /router/writes/apply": z.object({ token: z.string().min(1).max(128) }).strict(),
    // Capture control: interface is optional (absent = the engine's default
    // interface); anything else is rejected at the boundary.
    "POST /traffic/capture/start": z
        .object({ interface: z.string().min(1).max(64).optional() })
        .strict(),
    "PUT /dns": z
        .object({
            provider: z.enum(["adguard"]),
            baseUrl: z.string(),
            username: z.string(),
            password: z.string().optional(),
            enableWriteControl: z.boolean().optional(),
        })
        .strict(),
    // Office probe: the body is optional in spirit — {} (or an omitted
    // body on the unversioned surface) probes every known device, and an
    // explicit host list probes those. v1 always needs the JSON object
    // shape, so callers send at least {}.
    "POST /office/probe": z
        .object({
            hosts: z.array(z.string()).optional(),
            timeout: z.number().optional(),
        })
        .strict(),
    // ZKTeco attendance registration (commit AE): shape here, semantics
    // (host characters, port range) in the service where the error can
    // name the offender. Port is optional — 4370 is the ZKTeco default.
    "POST /zkteco/devices": z
        .object({
            model: z.string().min(1).max(120),
            host: z.string().min(1).max(253),
            port: z.number().int().min(1).max(65_535).optional(),
        })
        .strict(),
};

/** Finds the schema for a request, or null when the route has no body contract. */
function findSchemaKey(method: string, segments: string[]): string | null {
    for (const [key, schema] of Object.entries(BODY_SCHEMAS)) {
        const [schemaMethod, pattern] = key.split(" ");
        if (schemaMethod !== method) continue;
        const wanted = pattern.split("/").slice(1);
        if (wanted.length !== segments.length) continue;
        if (wanted.every((part, i) => part.startsWith(":") || part === segments[i])) return key;
    }
    return null;
}

/** First validation issue as a readable message. */
function zodMessage(error: z.ZodError): string {
    const issue = error.issues[0];
    if (!issue) return "invalid request body";
    const field = issue.path.join(".");
    return field ? `${field}: ${issue.message}` : issue.message;
}

/**
 * Handles one /api/v1/* request: validate the body against the route's
 * schema (if any), forward it to the unversioned router, and wrap a 2xx
 * JSON payload in `{ data }`. Throws HttpError on validation failures so
 * the central error handler shapes the response.
 */
export async function v1Dispatch(
    request: Request,
    ctx: AppContext,
    route: RouteHandler,
): Promise<Response> {
    const url = new URL(request.url);
    const segments = url.pathname.split("/").filter(Boolean).slice(2); // drop ["api", "v1"]
    const method = request.method.toUpperCase();

    let bodyText: string | undefined;
    const schemaKey = findSchemaKey(method, segments);
    if (schemaKey !== null) {
        bodyText = await request.text();
        let parsed: unknown;
        try {
            parsed = JSON.parse(bodyText);
        } catch {
            throw badRequest("request body must be a JSON object");
        }
        const result = BODY_SCHEMAS[schemaKey].safeParse(parsed);
        if (!result.success) throw badRequest(zodMessage(result.error));
    }

    // Rewrite /api/v1/... → /api/... so routing, auth, and RBAC apply
    // unchanged; re-send the body we already validated (when there is one).
    url.pathname = url.pathname.replace(/^\/api\/v1(?=\/|$)/, "/api");
    const init: RequestInit = { method: request.method, headers: request.headers };
    if (bodyText !== undefined) init.body = bodyText;
    const forwarded = new Request(url.toString(), init);

    const response = await route(forwarded, ctx);

    // Success envelope; errors, non-JSON responses (e.g. SSE during the
    // migration window) and downloads pass through untouched. Attachment
    // responses (the ZKTeco export, commit AF) are files, not RPC replies —
    // wrapping them in {data} would corrupt the artifact and drop its
    // Content-Disposition.
    const contentType = response.headers.get("Content-Type") ?? "";
    const disposition = response.headers.get("Content-Disposition") ?? "";
    if (!response.ok || !contentType.includes("application/json") || disposition.startsWith("attachment")) return response;
    const data = await response.json();
    return new Response(JSON.stringify({ data }), {
        status: response.status,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
}
