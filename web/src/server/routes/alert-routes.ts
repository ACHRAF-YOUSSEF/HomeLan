import { nowIso } from "../../db/index";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { HttpError, badRequest, jsonResponse } from "./http";

/**
 * Alert routes (model v2, commit W): the commit-M unknown-device surface
 * plus acknowledge. The security-center detectors raise the same alert
 * shape (evidence/confidence/detector/dedup); this surface stays small —
 * the dedicated /api/v1/security routes (commit Z) grow alongside the
 * dashboard. Dismissal is idempotent and terminal; acknowledgement means
 * "seen, still under investigation" and keeps the alert out of the open
 * badge. Every state change is audited, rejections included.
 */

/** GET /api/alerts — all alerts, live first, dismissed kept as history. */
export function handleAlertList(ctx: AppContext): Response {
    return jsonResponse({ alerts: ctx.alerts.list() });
}

/** Shared 404-check for the ack/dismiss routes. */
function requireAlert(ctx: AppContext, id: string): number {
    const alertId = Number(id);
    if (!Number.isInteger(alertId) || alertId < 1) badRequest(`'${id}' is not a valid alert id`);
    const existing = ctx.alerts.get(alertId);
    if (!existing) throw new HttpError(404, "not_found", `no alert with id ${id}`);
    return alertId;
}

/**
 * POST /api/alerts/:id/ack — acknowledges one open alert: "seen, still
 * under investigation". Only open alerts acknowledge; re-acknowledging an
 * already-acknowledged or dismissed alert is a no-op that returns the
 * current record instead of erroring, so clients never race the state.
 */
export function handleAlertAck(id: string, ctx: AppContext): Response {
    const alertId = requireAlert(ctx, id);
    const existing = ctx.alerts.get(alertId)!;
    if (existing.status !== "open") return jsonResponse(existing);

    ctx.alerts.acknowledgeById(alertId, nowIso());
    const updated = ctx.alerts.get(alertId);
    if (!updated) throw new HttpError(500, "internal", `alert ${alertId} vanished mid-ack`);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "alert_ack",
        target: updated.deviceIp === null ? null : { ip: updated.deviceIp },
        detail: `acknowledged ${updated.kind} alert #${alertId} (detector ${updated.detector}, subject ${updated.targetLabel})`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("alert_updated", updated);
    return jsonResponse(updated);
}

/**
 * POST /api/alerts/:id/dismiss — dismisses one alert. Idempotent:
 * dismissing an already-dismissed alert returns it unchanged instead of
 * erroring, so clients never have to race the state.
 */
export function handleAlertDismiss(id: string, ctx: AppContext): Response {
    const alertId = requireAlert(ctx, id);
    const existing = ctx.alerts.get(alertId)!;
    if (existing.status === "dismissed") return jsonResponse(existing);

    ctx.alerts.dismissById(alertId, nowIso());
    const updated = ctx.alerts.get(alertId);
    if (!updated) throw new HttpError(500, "internal", `alert ${alertId} vanished mid-dismiss`);

    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "alert_dismiss",
        target: updated.deviceIp === null ? null : { ip: updated.deviceIp },
        detail: `dismissed ${updated.kind} alert #${alertId} (detector ${updated.detector}, subject ${updated.targetLabel})`,
        result: "ok",
    });
    ctx.hub.broadcast("audit", entry);
    ctx.hub.broadcast("alert_updated", updated);
    return jsonResponse(updated);
}