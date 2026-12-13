import type { AppContext } from "./context";
import { actorOf } from "./context";
import { DEFAULT_VISIBILITY_NOTE } from "./traffic-routes";
import { jsonResponse } from "./http";

/**
 * Security API (Phase 5, commit Z): reads over the security loop's output
 * plus one immediate manual tick. The honesty contract (audit §14.8, §18)
 * is enforced here structurally:
 *
 *  * the anomaly feed forwards the engine's own response verbatim — an
 *    unconfigured engine is an honest empty feed ("never probed"), an
 *    unreachable engine surfaces as an error, and nothing is ever simulated;
 *  * every detector finding is a suspicion: the loop carries confidence
 *    labels and evidence, and these routes never reframe a finding as a
 *    confirmed attack;
 *  * the §18 visibility note travels with the status and the feed, since
 *    what the engine section can see is bounded by what capture can see;
 *  * the manual scan runs the real loop tick and reports what each section
 *    actually did — engine failures show up in the report, never as a fake
 *    success.
 */

/**
 * GET /api/security/status — the loop's health and the engine-section
 * precondition. The loop always runs (its local sections work without the
 * engine); engineConfigured=false means the engine section no-ops, stated
 * plainly rather than hidden.
 */
export function handleSecurityStatus(ctx: AppContext): Response {
    return jsonResponse({
        loop: ctx.securityLoop.status(),
        engineConfigured: ctx.engine.configured,
        visibilityNote: DEFAULT_VISIBILITY_NOTE,
    });
}

/**
 * GET /api/security/anomalies — the engine's live anomaly ring, forwarded
 * verbatim. The ring is per-session and the engine never persists, so this
 * feed shows what the current capture session observed; the alerts folded
 * from it (SQLite) are what survive a restart, and the suspicion list on
 * the dashboard reads those.
 */
export async function handleSecurityAnomalies(ctx: AppContext): Promise<Response> {
    if (!ctx.engine.configured) {
        // Honest empty state: never probed, so there is nothing to report.
        // The note explains the bound on what the feed could ever show.
        return jsonResponse({
            configured: false,
            anomalies: [],
            count: 0,
            visibilityNote: DEFAULT_VISIBILITY_NOTE,
        });
    }
    // Unconfigured never reaches here; unreachable throws EngineError, which
    // toErrorResponse maps to an honest 503 carrying the engine's own words.
    const { anomalies, count, visibility_note } = await ctx.engine.anomalies();
    return jsonResponse({ configured: true, anomalies, count, visibilityNote: visibility_note });
}

/**
 * POST /api/security/scan — one immediate loop tick (operator-level, like
 * capture control). runOnce never throws: each section's failure lands in
 * the report with its error, so the response tells the truth about what
 * ran, what failed, and what was raised. The audit entry mirrors the
 * report; a partially failing tick is audited as an error.
 */
export async function handleSecurityScan(ctx: AppContext): Promise<Response> {
    const report = await ctx.securityLoop.runOnce();
    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "security_scan",
        detail:
            `engine ok=${report.engine.ok} fetched=${report.engine.fetched} raised=${report.engine.raised}` +
            ` · dns clients=${report.dns.clients} findings=${report.dns.findings} raised=${report.dns.raised}` +
            ` · services checked=${report.services.checked} findings=${report.services.findings} raised=${report.services.raised}`,
        result: report.ok ? "ok" : "error",
        error: report.ok ? null : (report.engine.error ?? report.dns.error ?? report.services.error),
    });
    ctx.hub.broadcast("audit", entry);
    // Alerts raised by this tick were already broadcast individually by the
    // loop's onAlertRaised hook (main.ts), so open dashboards are current.
    return jsonResponse({ report });
}