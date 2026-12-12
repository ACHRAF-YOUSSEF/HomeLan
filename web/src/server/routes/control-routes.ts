import type { AppContext } from "./context";
import { actorOf } from "./context";
import { badRequest, jsonResponse, parseBody } from "./http";

/** POST /api/control/block — block a device's internet access (confirm required). */
export async function handleBlock(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    await ctx.control.setInternetAccess(actorOf(ctx), requireIp(body), "block", body.confirm);
    return jsonResponse({ ok: true });
}

/** POST /api/control/unblock — restore a device's internet access. */
export async function handleUnblock(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    await ctx.control.setInternetAccess(actorOf(ctx), requireIp(body), "unblock", body.confirm);
    return jsonResponse({ ok: true });
}

function requireIp(body: Record<string, unknown>): string {
    const ip = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.split(".").some((p) => Number(p) > 255)) {
        badRequest("ip must be a valid IPv4 address");
    }
    return ip;
}

/** GET /api/schedules — pending scheduled actions (soonest first). */
export function handleScheduleList(ctx: AppContext): Response {
    return jsonResponse({ schedules: ctx.schedules.list() });
}

/** POST /api/schedules — queue a block/unblock for a future time. */
export async function handleScheduleCreate(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const item = ctx.control.schedule(actorOf(ctx), { ip: requireIp(body), action: body.action, at: body.at });
    return jsonResponse(item, 201);
}

/** DELETE /api/schedules/:id — cancel a scheduled action. */
export function handleScheduleCancel(id: string, ctx: AppContext): Response {
    ctx.control.cancelSchedule(actorOf(ctx), id);
    return jsonResponse({ ok: true });
}