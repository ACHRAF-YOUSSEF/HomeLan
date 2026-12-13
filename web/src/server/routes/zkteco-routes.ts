import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, jsonResponse, parseBody } from "./http";

/**
 * ZKTeco attendance API (Phase 7 foundation, commit AE).
 *
 * The surface is real — registration, honest status, audited probes — but
 * no protocol is implemented: no ZKTeco model has been identified yet
 * (audit §19). Every connection attempt therefore answers 501 with the
 * reason named, never a simulated success. Reads of punch *records* are
 * operator-level (personal data, audit §14.6); everything else here follows
 * the generic read/write rules.
 */

/** GET /api(/v1)/zkteco — the honest integration state. */
export function handleZKTecoStatus(ctx: AppContext): Response {
    return jsonResponse(ctx.zkteco.status());
}

/** GET /api(/v1)/zkteco/devices — registered terminals. */
export function handleZKTecoDeviceList(ctx: AppContext): Response {
    return jsonResponse({ devices: ctx.zkteco.listDevices() });
}

/**
 * POST /api(/v1)/zkteco/devices — register a terminal (operator via
 * minRoleFor). The v1 surface validates the body shape; the service
 * re-validates semantics and audits the registration.
 */
export async function handleZKTecoDeviceCreate(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const device = ctx.zkteco.registerDevice(actorOf(ctx), body);
    return jsonResponse(device, 201);
}

/** DELETE /api(/v1)/zkteco/devices/:id — remove a terminal and its history. */
export function handleZKTecoDeviceRemove(id: string, ctx: AppContext): Response {
    ctx.zkteco.removeDevice(actorOf(ctx), decodeURIComponent(id));
    return jsonResponse({ ok: true });
}

/** GET /api(/v1)/zkteco/devices/:id/events — punch pointers, newest first. */
export function handleZKTecoDeviceEvents(id: string, request: Request, ctx: AppContext): Response {
    const deviceId = decodeURIComponent(id);
    // Unknown devices 404 before any query runs — an empty list for a
    // terminal that does not exist would be a lie by omission.
    const device = ctx.zkteco.getDevice(deviceId);
    if (!device) throw new HttpError(404, "not_found", `no attendance terminal with id '${deviceId}'`);

    const url = new URL(request.url);
    const limitParam = url.searchParams.get("limit");
    const olderThan = url.searchParams.get("olderThan");
    let limit: number | undefined;
    if (limitParam !== null) {
        const parsed = Number(limitParam);
        if (!Number.isInteger(parsed) || parsed < 1) throw new HttpError(400, "bad_request", "limit must be a positive integer");
        limit = parsed;
    }
    if (olderThan !== null && Number.isNaN(new Date(olderThan).getTime())) {
        throw new HttpError(400, "bad_request", "olderThan must be an RFC3339 timestamp");
    }

    const events = ctx.zkteco.listEvents(deviceId, { limit, olderThan: olderThan ?? null });
    return jsonResponse({ events });
}

/**
 * GET /api(/v1)/zkteco/devices/:id/events/export?format=json|csv —
 * one terminal's punch history as a JSON envelope or CSV download
 * (audit §12: export = JSON/CSV per entity). Operator-level like the
 * events read itself — export is access to the same personal data.
 */
export function handleZKTecoDeviceEventsExport(id: string, request: Request, ctx: AppContext): Response {
    const deviceId = decodeURIComponent(id);
    const url = new URL(request.url);
    const formatParam = url.searchParams.get("format");
    if (formatParam !== null && formatParam !== "json" && formatParam !== "csv") {
        throw new HttpError(400, "bad_request", "format must be 'json' or 'csv'");
    }

    const exportResult = ctx.zkteco.exportEvents(actorOf(ctx), deviceId, { format: formatParam ?? "json" });

    // Same attachment for both formats — an export is a download, and
    // personal data never sits in a cache.
    return new Response(exportResult.body, {
        headers: {
            "Content-Type": exportResult.contentType,
            "Content-Disposition": `attachment; filename="${exportResult.filename}"`,
            "Cache-Control": "no-store",
        },
    });
}

/**
 * POST /api(/v1)/zkteco/devices/:id/test — connectivity probe. Today this
 * always answers 501 with the reason named (no protocol implemented); the
 * attempt is audited either way so probe history is real.
 */
export async function handleZKTecoDeviceTest(id: string, ctx: AppContext): Promise<Response> {
    const result = await ctx.zkteco.testDevice(actorOf(ctx), decodeURIComponent(id));
    return jsonResponse(result);
}