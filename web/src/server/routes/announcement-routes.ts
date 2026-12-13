import type { AnnouncementAudience } from "../../shared/types";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse, parseBody } from "./http";

/**
 * Announcements API (Phase 6, commit AA): the dashboard's broadcast medium —
 * a short note posted by an admin, visible to whoever the audience names
 * while it is valid. Audit §19 scopes this phase's announcements to
 * "DB-backed, dashboard-only": there is no push beyond the live channel, no
 * delivery guarantee, and nothing here is network telemetry.
 *
 * Honesty rules:
 *  * the server filters reads by the caller's role — a targeted note is
 *    never handed to users it was not addressed to (admins see the full set
 *    because they administer the medium);
 *  * expired records leave every read automatically at read time; DELETE is
 *    the early removal, expiry the late one;
 *  * posting and removing are audited (who said what, when).
 */

const VALID_AUDIENCE: ReadonlySet<string> = new Set(["all", "viewer", "operator", "admin"]);

/** GET /api(/v1)/announcements — visible announcements, newest first. */
export function handleAnnouncementList(ctx: AppContext): Response {
    const role = ctx.session?.role ?? "viewer";
    // Admins administer the medium: they see every note, including ones
    // targeted at other roles. Everyone else sees "all" + their own role.
    // Expired records stay in the payload (dimmed by the reader) so the
    // medium can always be cleaned up; the record carries its own expiry.
    const announcements = role === "admin" ? ctx.announcements.listAll() : ctx.announcements.listFor(role);
    return jsonResponse({ announcements });
}

/**
 * POST /api(/v1)/announcements — post an announcement (admin-only; RBAC is
 * enforced by minRoleFor's default admin rule). The v1 surface validates the
 * body shape; this handler validates the semantics the schema cannot: the
 * audience vocabulary and a parseable expiry.
 */
export async function handleAnnouncementCreate(request: Request, ctx: AppContext): Promise<Response> {
    const body = (await parseBody(request)) as { title?: unknown; body?: unknown; audience?: unknown; expiresAt?: unknown };
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const text = typeof body.body === "string" ? body.body.trim() : "";
    if (title === "") badRequest("title is required");
    if (title.length > 200) badRequest("title is at most 200 characters");
    if (text === "") badRequest("body is required");
    if (text.length > 4000) badRequest("body is at most 4000 characters");

    const audience = normalizeAudience(body.audience);
    const expiresAt = normalizeExpiry(body.expiresAt);

    const record = ctx.announcements.create({
        title,
        body: text,
        audience,
        author: actorOf(ctx),
        createdAt: new Date().toISOString(),
        expiresAt,
    });
    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "announcement_create",
        detail: `"${title}" → audience ${audience.join(", ")}${expiresAt ? `, expires ${expiresAt}` : ""}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("announcements_changed", undefined);
    return jsonResponse(record, 201);
}

/** DELETE /api(/v1)/announcements/:id — remove an announcement (admin-only). */
export function handleAnnouncementDelete(id: string, ctx: AppContext): Response {
    const removed = ctx.announcements.deleteById(id);
    if (!removed) throw new HttpError(404, "not_found", `no announcement with id '${id}'`);
    const entry = ctx.audit.append({ actor: actorOf(ctx), action: "announcement_delete", detail: `id ${id}`, result: "ok" });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("announcements_changed", undefined);
    return jsonResponse({ ok: true });
}

function normalizeAudience(input: unknown): AnnouncementAudience[] {
    if (input === undefined || input === null) return ["all"];
    if (!Array.isArray(input) || input.length === 0) badRequest("audience must be a non-empty array");
    const normalized: AnnouncementAudience[] = [];
    for (const entry of input) {
        if (typeof entry !== "string" || !VALID_AUDIENCE.has(entry)) {
            badRequest(`audience entry '${String(entry)}' is not one of: all, viewer, operator, admin`);
        }
        if (!normalized.includes(entry as AnnouncementAudience)) normalized.push(entry as AnnouncementAudience);
    }
    return normalized;
}

/**
 * Validates an expiry: null/absent = never expires; otherwise an ISO-8601
 * timestamp that actually parses and lies in the future (an expiry already
 * passed would create a record no read ever shows — refuse it at the door
 * instead).
 */
function normalizeExpiry(input: unknown): string | null {
    if (input === undefined || input === null) return null;
    if (typeof input !== "string") badRequest("expiresAt must be an ISO-8601 timestamp or null");
    const at = new Date(input);
    if (Number.isNaN(at.getTime())) badRequest(`expiresAt '${input}' is not a valid timestamp`);
    if (at.getTime() <= Date.now()) badRequest("expiresAt must be in the future");
    return at.toISOString();
}