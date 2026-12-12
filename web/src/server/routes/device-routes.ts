import { DEVICE_CATEGORIES, type DeviceCategory } from "../../shared/types";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse, parseBody, requireIpParam } from "./http";

// Single source of truth lives in shared/types (mirrors the SQLite CHECK
// from migration 004); this set is just a fast lookup for validation.
const CATEGORIES: ReadonlySet<string> = new Set(DEVICE_CATEGORIES);

/** GET /api/devices — full registry (admin metadata included). */
export function handleDeviceList(ctx: AppContext): Response {
    return jsonResponse({ devices: ctx.store.list(), groups: ctx.groups.listGroups() });
}

/** GET /api/services — well-known port → service-name seeds (labels only). */
export function handleServiceSeeds(ctx: AppContext): Response {
    return jsonResponse({ services: ctx.services.list() });
}

/** GET /api/devices/:ip — single device by IPv4 address. */
export function handleDeviceGet(ip: string, ctx: AppContext): Response {
    const record = ctx.store.get(requireIpParam(ip));
    if (!record) throw new HttpError(404, "not_found", `no device with ip ${ip}`);
    return jsonResponse(record);
}

/**
 * GET /api/devices/:ip/identity — the device dashboard's detail surface
 * (commit N): the record, its permanent UUID, the observation log, and the
 * identity mutation history. Read-only; a viewer-level read like every GET.
 */
export function handleDeviceIdentity(ip: string, ctx: AppContext): Response {
    const detail = ctx.store.identityDetail(requireIpParam(ip));
    if (!detail) throw new HttpError(404, "not_found", `no device with ip ${ip}`);
    return jsonResponse(detail);
}

/** PATCH /api/devices/:ip — admin overlay edits (name/category/trusted). */
export async function handleDevicePatch(ip: string, request: Request, ctx: AppContext): Promise<Response> {
    const address = requireIpParam(ip);
    if (!ctx.store.has(address)) throw new HttpError(404, "not_found", `no device with ip ${ip}`);

    const body = await parseBody(request);
    const patch: { name?: string | null; category?: DeviceCategory; trusted?: boolean } = {};
    const changes: string[] = [];

    if ("name" in body) {
        if (body.name !== null && typeof body.name !== "string") badRequest("name must be a string or null");
        patch.name = body.name === null ? null : String(body.name);
        changes.push("name");
    }
    if ("category" in body) {
        if (typeof body.category !== "string" || !CATEGORIES.has(body.category)) {
            badRequest(`category must be one of ${[...CATEGORIES].join(", ")}`);
        }
        patch.category = body.category as DeviceCategory;
        changes.push("category");
    }
    if ("trusted" in body) {
        if (typeof body.trusted !== "boolean") badRequest("trusted must be a boolean");
        patch.trusted = body.trusted;
        changes.push("trusted");
    }
    if (changes.length === 0) badRequest("nothing to update: provide name, category and/or trusted");

    // The store is the single write path: it reflects the change in memory
    // and writes through to SQLite, so the edit is durable and visible
    // without waiting for a scan.
    const record = ctx.store.get(address)!;
    ctx.store.setOverlay(address, patch);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: `device_update ${address}`,
        target: { ip: address, name: record.name ?? undefined },
        detail: `fields updated: ${changes.join(", ")}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("inventory_changed", {});

    return jsonResponse(ctx.store.get(address));
}

/** POST /api/groups — create a named device group. */
export async function handleGroupCreate(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) badRequest("group name is required");
    if (name.length > 48) badRequest("group name too long (max 48 characters)");
    const group = ctx.groups.createGroup(crypto.randomUUID(), name);
    const entry = ctx.audit.append({ actor: actorOf(ctx), action: "group_create", detail: `created '${group.name}'`, result: "ok" });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse(group, 201);
}

/** DELETE /api/groups/:id — remove a group. */
export function handleGroupDelete(id: string, ctx: AppContext): Response {
    if (!ctx.groups.removeGroup(id)) throw new HttpError(404, "not_found", `no group with id ${id}`);
    const entry = ctx.audit.append({ actor: actorOf(ctx), action: "group_delete", detail: `removed group ${id}`, result: "ok" });
    ctx.hub.broadcast("audit", entry);
    return jsonResponse({ ok: true });
}

/** POST /api/groups/:id/members — add an IPv4 to a group. */
export async function handleGroupAddMember(groupId: string, request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const ip = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.split(".").some((p) => Number(p) > 255)) badRequest("ip must be IPv4");
    if (!ctx.groups.hasGroup(groupId)) throw new HttpError(404, "not_found", `no group with id ${groupId}`);
    const added = ctx.groups.addMember(groupId, ip);
    if (!added) throw new HttpError(409, "conflict", `${ip} is already a member (or group state changed)`);
    return jsonResponse({ ok: true }, 201);
}

/** DELETE /api/groups/:id/members?ip=... — remove an IPv4 from a group. */
export function handleGroupRemoveMember(groupId: string, request: Request, ctx: AppContext): Response {
    const ip = new URL(request.url).searchParams.get("ip") ?? "";
    if (!ctx.groups.removeMember(groupId, ip)) throw new HttpError(404, "not_found", `member ${ip || "(none)"} not in group`);
    return jsonResponse({ ok: true });
}