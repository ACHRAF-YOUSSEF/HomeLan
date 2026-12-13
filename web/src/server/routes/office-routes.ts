import type { OfficeProbeHostResult, OfficeProbeResult } from "../../shared/types";
import { OFFICE_PORT_PRESET, deriveOfficeResources, officeHintsFor, officeRolesFor } from "../../shared/office-services";
import { EngineError } from "../../services/engine-client";
import type { AppContext } from "./context";
import { actorOf } from "./context";
import { badRequest, jsonResponse, validatedTimeout } from "./http";

/**
 * Office service probing (Phase 6, commit AB): one bounded probe per host
 * against the curated office port preset, orchestrated Bun-side on top of
 * the engine's `ports()` — no engine changes needed.
 *
 * Honesty rules (audit §14.8):
 * - open ports are evidence, never proof: the response carries per-port
 *   hints and aggregated role *suggestions*; nothing here categorizes a
 *   device or touches its category;
 * - hosts that could not be probed carry an honest error, never zeros
 *   that look like observations;
 * - an engine-wide failure propagates as the engine's own error (503
 *   unconfigured / 502-family unreachable) instead of a wall of per-host
 *   noise.
 *
 * Persistence: open ports are *merged* into a device's existing
 * open_ports (a narrow-scope scan never discards evidence a wider one
 * found). Explicit IPv4 targets that are not yet known get an honest
 * placeholder row (never seen, no MAC) so operator-declared hosts keep
 * their evidence; hostname targets are probed and reported but not
 * persisted — the device table's natural key is an IP.
 */

/** Bounds per request: explicit hosts and the known-device fallback. */
const MAX_EXPLICIT_HOSTS = 32;
const MAX_KNOWN_DEVICE_TARGETS = 64;
/** Engine calls in flight at once; each is itself semaphore-bounded. */
const PROBE_CONCURRENCY = 8;

const HOST_PATTERN = /^[A-Za-z0-9._:-]+$/;
const IPV4_PATTERN = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

/**
 * Parses the request body. The v1 surface validates `{hosts?, timeout?}`
 * at the boundary and always forwards a JSON object; the unversioned
 * surface is lenient — an absent or empty body means "probe every device
 * Homelan knows about".
 */
async function parseProbeBody(request: Request): Promise<Record<string, unknown>> {
    const text = (await request.text()).trim();
    if (text === "") return {};
    let parsed: unknown;
    try {
        parsed = JSON.parse(text);
    } catch {
        badRequest("request body must be valid JSON");
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        badRequest("request body must be a JSON object");
    }
    return parsed as Record<string, unknown>;
}

function errorMessage(error: unknown): string {
    if (error instanceof EngineError) return error.message;
    if (error instanceof Error) return error.message;
    return String(error);
}

/**
 * GET /api/office/resources — the office inventory (viewer-level via the
 * GET rule): every known device with at least one open office-preset port,
 * with the suggestions those ports evidence. Derived at read time from the
 * registry — nothing is stored as a categorization, and a device's category
 * is returned exactly as the operator left it.
 */
export function handleOfficeResources(ctx: AppContext): Response {
    return jsonResponse({ resources: deriveOfficeResources(ctx.store.list()) });
}

/** POST /api/office/probe — probe hosts for office services (operator). */
export async function handleOfficeProbe(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseProbeBody(request);

    // --- resolve targets -------------------------------------------------
    let targets: string[];
    let targetMode: OfficeProbeResult["targetMode"];
    let truncated = false;
    if (Array.isArray(body.hosts) && body.hosts.length > 0) {
        targetMode = "explicit";
        targets = [];
        for (const entry of body.hosts) {
            if (typeof entry !== "string" || !HOST_PATTERN.test(entry.trim()) || entry.trim() === "") {
                badRequest(`invalid host '${String(entry)}'`);
            }
            const host = entry.trim();
            if (!targets.includes(host)) targets.push(host);
        }
        if (targets.length > MAX_EXPLICIT_HOSTS) badRequest(`at most ${MAX_EXPLICIT_HOSTS} hosts per probe`);
    } else {
        targetMode = "known-devices";
        const ips = ctx.store.list().map((device) => device.ip);
        truncated = ips.length > MAX_KNOWN_DEVICE_TARGETS;
        targets = ips.slice(0, MAX_KNOWN_DEVICE_TARGETS);
    }
    if (targets.length === 0) badRequest("no targets to probe (no known devices yet — run a discovery sweep first)");

    const timeoutSeconds = validatedTimeout(body.timeout, 1);

    // --- probe (bounded concurrency, honest per-host failures) ------------
    type Outcome = { host: string; openPorts: number[]; error: string | null };
    const outcomes: Outcome[] = [];
    let firstFailure: unknown = null;
    for (let i = 0; i < targets.length; i += PROBE_CONCURRENCY) {
        const chunk = targets.slice(i, i + PROBE_CONCURRENCY);
        const settled = await Promise.allSettled(
            chunk.map(async (host): Promise<Outcome> => {
                const scan = await ctx.engine.ports({ host, ports: [...OFFICE_PORT_PRESET], timeoutSeconds });
                return { host, openPorts: scan.results.filter((r) => r.open).map((r) => r.port), error: null };
            }),
        );
        chunk.forEach((host, index) => {
            const outcome = settled[index];
            if (outcome?.status === "fulfilled") {
                outcomes.push(outcome.value);
                return;
            }
            const reason = outcome?.status === "rejected" ? outcome.reason : new Error("probe aborted");
            if (firstFailure === null) firstFailure = reason;
            outcomes.push({ host, openPorts: [], error: errorMessage(reason) });
        });
    }

    // If every host failed the same engine-level way, that is an engine
    // outage, not 32 per-host facts: surface the engine's own error (503
    // unconfigured / engine_unreachable) instead of a wall of per-host noise.
    if (firstFailure !== null && outcomes.every((outcome) => outcome.error !== null)) {
        throw firstFailure;
    }

    // --- persist evidence (merge, never discard) ---------------------------
    let persistedAny = false;
    const hosts: OfficeProbeHostResult[] = targets.map((host) => {
        const outcome = outcomes.find((candidate) => candidate.host === host);
        const openPorts = outcome?.openPorts ?? [];
        const error = outcome?.error ?? null;
        let persisted = false;
        let persistNote: string | null = null;
        if (error === null) {
            if (!IPV4_PATTERN.test(host)) {
                persistNote = "hostname targets are reported but not persisted — device rows are keyed by IP";
            } else {
                const record = ctx.store.ensureDevice(host);
                if (record) {
                    const merged = Array.from(new Set([...(record.openPorts ?? []), ...openPorts])).sort((a, b) => a - b);
                    persisted = ctx.store.setOpenPorts(host, merged);
                    persistedAny ||= persisted;
                } else {
                    persistNote = "device row unavailable";
                }
            }
        }
        return { host, openPorts, hints: officeHintsFor(openPorts), roles: officeRolesFor(openPorts), persisted, persistNote, error };
    });

    if (persistedAny) ctx.hub.broadcast("inventory_changed", {});

    const totalOpen = hosts.reduce((sum, host) => sum + host.openPorts.length, 0);
    const failed = hosts.filter((host) => host.error !== null).length;
    const entry = ctx.audit.append({
        actor: actorOf(ctx),
        action: "office_probe",
        detail: `targets=${targetMode}(${targets.length}) preset=${OFFICE_PORT_PRESET.length} open=${totalOpen} failed=${failed}`,
        result: failed === targets.length ? "error" : "ok",
        error: failed > 0 && failed < targets.length ? `${failed}/${targets.length} hosts failed` : null,
    });
    ctx.hub.broadcast("audit", entry);

    const result: OfficeProbeResult = { targetMode, targetCount: targets.length, truncated, presetPorts: [...OFFICE_PORT_PRESET], hosts };
    return jsonResponse(result);
}