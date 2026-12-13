import type { TrafficCaptureSnapshot, TrafficCaptureSourceInfo } from "../../shared/types";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { EngineError } from "../../services/engine-client";
import type { CaptureSourceRow } from "../../db/repos";
import { badRequest, jsonResponse, parseBody } from "./http";

/**
 * Traffic API (commit V): capture control through the engine + reads of
 * Homelan's own flow mirror. The honesty contract (audit §18) is enforced
 * here structurally:
 *
 *  * status probes the engine once and reports what it actually said —
 *    unconfigured means "never probed", unreachable carries the error text,
 *    and the registry's cached status is labelled a cache, never a claim;
 *  * flows are read from the SQLite mirror only — never a live engine probe —
 *    so the table shows exactly what capture observed, nothing simulated;
 *  * start/stop are forwarded verbatim: engine failures (unknown interface,
 *    missing CAP_NET_RAW, nothing running) surface with the engine's own
 *    message and are audited as errors — never a fake success;
 *  * the §18 visibility note travels with every response.
 */

/**
 * Fallback wording for the §18 visibility note when neither the live engine
 * nor the registry cache can supply it (first boot, engine never polled).
 * This states a fixed architectural fact of the deployment — what a switched
 * LAN allows one host to observe — not engine state, so Homelan's own
 * contract may say it without the engine. Keep in sync with
 * crates/homelan-engine/src/capture.rs VISIBILITY_NOTE and audit §18.
 */
export const DEFAULT_VISIBILITY_NOTE =
    "engine capture on a switched LAN observes broadcast/multicast traffic and this host's own unicast traffic only — unicast between other devices is not visible without SPAN/TAP";

const FLOW_LIMIT_DEFAULT = 500;
const FLOW_LIMIT_MAX = 5000;

/** The engine row of the registry (exactly one, by contract — commit U). */
function engineSourceRow(sources: CaptureSourceRow[]): CaptureSourceRow | null {
    return sources.find((row) => row.kind === "engine_capture") ?? null;
}

/** Parses the registry's cached status JSON; corrupt cache is simply absent. */
function parseCachedStatus(json: string | null): TrafficCaptureSnapshot | null {
    if (json === null || json.trim() === "") return null;
    try {
        const parsed = JSON.parse(json) as TrafficCaptureSnapshot;
        return typeof parsed?.running === "boolean" ? parsed : null;
    } catch {
        return null;
    }
}

/** The §18 note: engine's verbatim wording when known, contract otherwise. */
function visibilityNote(live: TrafficCaptureSnapshot | null, cached: TrafficCaptureSnapshot | null): string {
    return live?.visibility_note ?? cached?.visibility_note ?? DEFAULT_VISIBILITY_NOTE;
}

function sourceInfo(row: CaptureSourceRow): TrafficCaptureSourceInfo {
    return {
        kind: row.kind,
        interface: row.interface,
        active: row.active,
        error: row.error,
        lastSeenAt: row.last_seen_at,
    };
}

/** GET /api/traffic/status — capture control state + mirror health. */
export async function handleTrafficStatus(ctx: AppContext): Promise<Response> {
    let live: TrafficCaptureSnapshot | null = null;
    let captureError: string | null = null;
    if (ctx.engine.configured) {
        try {
            live = await ctx.engine.captureStatus();
        } catch (error) {
            // Honest failure state: the reason travels, nothing is simulated,
            // and the registry cache below may still show the last-known state.
            captureError = error instanceof Error ? error.message : String(error);
        }
    }

    const sources = ctx.captureSources.list();
    const engineRow = engineSourceRow(sources);
    const cached = parseCachedStatus(engineRow?.status_json ?? null);

    return jsonResponse({
        engineConfigured: ctx.engine.configured,
        capture: live,
        captureError,
        lastKnown: live === null ? cached : null,
        lastKnownAt: engineRow?.last_seen_at ?? null,
        mirror: ctx.flowIngest.status(),
        sources: sources.map(sourceInfo),
        flowCount: ctx.trafficFlows.count(),
        retentionDays: ctx.config.flowRetentionDays,
        visibilityNote: visibilityNote(live, cached),
    });
}

// ---------------------------------------------------------------------------
// Flows — the mirror's read side (never a live engine probe)
// ---------------------------------------------------------------------------

function validatedFlowLimit(value: string | null): number {
    if (value === null) return FLOW_LIMIT_DEFAULT;
    if (!/^\d{1,4}$/.test(value.trim())) badRequest("limit must be a positive integer");
    const limit = Number(value.trim());
    if (limit < 1 || limit > FLOW_LIMIT_MAX) badRequest(`limit must be between 1 and ${FLOW_LIMIT_MAX}`);
    return limit;
}

function validatedIpv4(value: string | null, field: string): string | undefined {
    if (value === null || value.trim() === "") return undefined;
    const trimmed = value.trim();
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(trimmed)) badRequest(`${field} must be an IPv4 address`);
    const octets = trimmed.split(".").map(Number);
    if (octets.some((octet) => octet > 255)) badRequest(`${field} is not a valid IPv4 address`);
    return trimmed;
}

function validatedDeviceId(value: string | null): string | undefined {
    if (value === null || value.trim() === "") return undefined;
    const trimmed = value.trim();
    if (trimmed.length > 64) badRequest("device_id is too long");
    return trimmed;
}

/** Proto filter: the engine's vocabulary (tcp, udp, icmp, ip/N), lowercased. */
function validatedProto(value: string | null): string | undefined {
    if (value === null || value.trim() === "") return undefined;
    const trimmed = value.trim().toLowerCase();
    if (!/^[a-z0-9/]{1,8}$/.test(trimmed)) badRequest("proto must be one of the engine's values (tcp, udp, icmp, ip/N)");
    return trimmed;
}

/** GET /api/traffic/flows — mirrored flows, newest window first. */
export function handleTrafficFlows(request: Request, ctx: AppContext): Response {
    const params = new URL(request.url).searchParams;
    const flows = ctx.trafficFlows.list({
        limit: validatedFlowLimit(params.get("limit")),
        srcIp: validatedIpv4(params.get("src_ip"), "src_ip"),
        dstIp: validatedIpv4(params.get("dst_ip"), "dst_ip"),
        deviceId: validatedDeviceId(params.get("device_id")),
        proto: validatedProto(params.get("proto")),
    });
    return jsonResponse({
        flows,
        count: flows.length,
        // The visibility limits travel with the data itself (audit §18).
        visibilityNote: visibilityNote(null, parseCachedStatus(engineSourceRow(ctx.captureSources.list())?.status_json ?? null)),
        retentionDays: ctx.config.flowRetentionDays,
    });
}

// ---------------------------------------------------------------------------
// Capture control — forwarded verbatim to the engine, audited, never faked
// ---------------------------------------------------------------------------

/** The optional interface field: absent/blank means the engine's default. */
function validatedInterface(body: Record<string, unknown>): string | undefined {
    if (body.interface === undefined || body.interface === null) return undefined;
    if (typeof body.interface !== "string") badRequest("interface must be a string");
    const trimmed = body.interface.trim();
    if (trimmed === "") return undefined;
    // Interface names are kernel device names: letters, digits, . _ : - only.
    if (!/^[A-Za-z0-9._:-]{1,64}$/.test(trimmed)) badRequest("interface contains unsupported characters");
    return trimmed;
}

/**
 * POST /api/traffic/capture/start — start capture on the engine. The engine
 * validates the interface and its own CAP_NET_RAW; refusals (unknown
 * interface, missing capability) come back as engine errors with their own
 * messages, are audited as errors, and are never turned into a success.
 */
export async function handleCaptureStart(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const interfaceName = validatedInterface(body);

    try {
        const status = await ctx.engine.captureStart(interfaceName);
        const entry = ctx.audit.append({
            actor: actorOf(ctx),
            action: "traffic_capture_start",
            detail: `interface=${interfaceName ?? "(engine default)"} running=${status.running} frames_seen=${status.frames_seen}`,
            result: "ok",
        });
        ctx.hub.broadcast("audit", entry);
        // Nudge the mirror so captured flows do not wait out the full poll
        // interval; runOnce never throws (failures surface in its report).
        void ctx.flowIngest.runOnce();
        return jsonResponse({ status });
    } catch (error) {
        if (error instanceof EngineError) {
            const entry = ctx.audit.append({
                actor: actorOf(ctx),
                action: "traffic_capture_start",
                detail: `interface=${interfaceName ?? "(engine default)"}`,
                result: "error",
                error: error.message,
            });
            ctx.hub.broadcast("audit", entry);
        }
        throw error; // toErrorResponse maps engine faults (503/400) honestly
    }
}

/**
 * POST /api/traffic/capture/stop — stop the running session. Stopping when
 * nothing runs is an engine 400 (invalid_capture_request) passed through
 * verbatim; nothing is faked in either direction.
 */
export async function handleCaptureStop(ctx: AppContext): Promise<Response> {
    try {
        const status = await ctx.engine.captureStop();
        const entry = ctx.audit.append({
            actor: actorOf(ctx),
            action: "traffic_capture_stop",
            detail: `frames_seen=${status.frames_seen} flows=${status.flows}`,
            result: "ok",
        });
        ctx.hub.broadcast("audit", entry);
        // Nudge the mirror so the registry row records the stop promptly.
        void ctx.flowIngest.runOnce();
        return jsonResponse({ status });
    } catch (error) {
        if (error instanceof EngineError) {
            const entry = ctx.audit.append({
                actor: actorOf(ctx),
                action: "traffic_capture_stop",
                detail: "stop requested",
                result: "error",
                error: error.message,
            });
            ctx.hub.broadcast("audit", entry);
        }
        throw error;
    }
}