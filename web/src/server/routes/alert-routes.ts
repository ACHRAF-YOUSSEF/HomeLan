import { nowIso } from "../../db/index";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse } from "./http";

/**
 * Lightweight unknown-device alerts (commit M). Raised automatically when
 * discovery finds a device without a category or trust assignment;
 * dismissed by the operator directly, or implicitly when the device gets
 * classified or trusted. The full evidence/confidence/ack model is Phase 5
 * work — this surface is deliberately small.
 */

/** GET /api/alerts — all alerts, open first, dismissed kept as history. */
export function handleAlertList(ctx: AppContext): Response {
    return jsonResponse({ alerts: ctx.alerts.list() });
}

/**
 * POST /api/alerts/:id/dismiss — acknowledges one alert. Idempotent:
 * dismissing an already-dismissed alert returns it unchanged instead of
 * erroring, so clients never have to race the state.
 */
export function handleAlertDismiss(id: string, ctx: AppContext): Response {
    const alertId = Number(id);
    if (!Number.isInteger(alertId) || alertId < 1) badRequest(`'${id}' is not a valid alert id`);

    const existing = ctx.alerts.get(alertId);
    if (!existing) throw new HttpError(404, "not_found", `no alert with id ${id}`);
    if (existing.status === "dismissed") return jsonResponse(existing);

    ctx.alerts.dismissById(alertId, nowIso());
    const updated = ctx.alerts.get(alertId);
    if (!updated) throw new HttpError(500, "internal", `alert ${alertId} vanished mid-dismiss`);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "alert_dismiss",
        target: { ip: updated.deviceIp },
        detail: `dismissed ${updated.kind} alert #${alertId}`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("alert_updated", updated);
    return jsonResponse(updated);
}