import type { DiscoverResult } from "../../shared/types";
import { EngineError } from "../../services/engine-client";
import type { AppContext } from "./context";
import { HttpError, badRequest, jsonResponse, parseBody, validatedInterval, validatedSubnet, validatedTimeout, validatedPortList } from "./http";

/** Derives a network CIDR from the first routable IPv4 interface (best effort). */
export function deriveDefaultSubnet(info: { interfaces: Array<{ address?: string | null; netmask?: string | null }> }): string | null {
    const toInt = (ip: string) => ip.split(".").map(Number).reduce((a, b) => (a * 256 + b) >>> 0);
    const popcount = (netmask: string) =>
        netmask.split(".").reduce((bits, octet) => bits + Number(octet).toString(2).padStart(8, "0").split("").filter((c) => c === "1").length, 0);

    for (const iface of info.interfaces) {
        if (!iface.address || !iface.netmask) continue;
        const prefix = popcount(iface.netmask);
        if (prefix < 1 || prefix > 32) continue;
        if (prefix === 32) continue; // host route: scanning a single IP is rarely the intent
        const network = (toInt(iface.address) & toInt(iface.netmask)) >>> 0;
        const octets = [(network >>> 24) & 255, (network >>> 16) & 255, (network >>> 8) & 255, network & 255];
        return `${octets.join(".")}/${prefix}`;
    }
    return null;
}

/** GET /api/info — host networking facts from the engine's interface probe. */
export async function handleInfo(ctx: AppContext): Promise<Response> {
    return jsonResponse(await ctx.engine.info());
}

/** POST /api/discover — one synchronous discovery sweep (auth required). */
export async function handleDiscover(request: Request, ctx: AppContext): Promise<Response> {
    let subnet: string;
    const body = await parseBody(request);
    if (body.subnet !== undefined && body.subnet !== null) {
        subnet = validatedSubnet(body.subnet);
    } else {
        // No explicit target: derive one from the engine's view of the host's
        // own interfaces so a first-time user can scan "their" network in one click.
        const info = await ctx.engine.info();
        const derived = deriveDefaultSubnet(info);
        if (!derived) badRequest("subnet required (could not derive it from local interfaces); e.g. 192.168.1.0/24");
        subnet = derived;
    }
    const timeoutSeconds = validatedTimeout(body.timeout, 1);
    const result: DiscoverResult = await ctx.engine.discover(subnet, timeoutSeconds);
    const report = ctx.store.applyScan(result.subnet, result.scanned_at, result.devices, "engine");
    ctx.hub.broadcast("scan", report);
    return jsonResponse(result);
}

/** POST /api/ports — scan a host for open ports (auth required). */
export async function handlePorts(request: Request, ctx: AppContext): Promise<Response> {
    const body = await parseBody(request);
    const host = requireHost(body);
    let ports: number[];
    if (Array.isArray(body.ports)) {
        ports = [];
        for (const p of body.ports) {
            if (!Number.isInteger(p) || p < 1 || p > 65_535) badRequest(`invalid port '${String(p)}' in list`);
            ports.push(p as number);
        }
        if (ports.length === 0) badRequest("ports list is empty");
        if (new Set(ports).size > 64) badRequest("at most 64 unique ports per scan");
    } else {
        ports = validatedPortList(body.ports); // comma-separated string, validated above
    }
    const result = await ctx.engine.ports({
        host,
        ports,
        timeoutSeconds: validatedTimeout(body.timeout, 1),
    });

    // Persist open-port evidence onto the device record when known (best effort).
    if (ctx.store.has(host)) {
        const openPorts = result.results.filter((r) => r.open).map((r) => r.port);
        if (ctx.store.setOpenPorts(host, openPorts)) ctx.hub.broadcast("inventory_changed", {});
    }

    return jsonResponse(result);
}

function requireHost(body: Record<string, unknown>): string {
    const value = body.host;
    if (typeof value !== "string" || value.trim() === "") badRequest("host is required");
    if (!/^[A-Za-z0-9._:-]+$/.test(value.trim())) badRequest("host contains unsupported characters");
    return value.trim();
}

/** GET /api/history?subnet=&limit= — sweeps recorded in SQLite, newest first. */
export function handleHistory(request: Request, ctx: AppContext): Response {
    const url = new URL(request.url);
    const subnetFilter = url.searchParams.get("subnet") ?? "";
    const limit = Math.min(Math.max(Number(url.searchParams.get("limit") ?? 50) || 50, 1), 500);

    const scans = ctx.scans.list({ subnet: subnetFilter || undefined, limit });
    return jsonResponse({ scans });
}

/** GET /api/watch — current monitoring status. */
export function handleWatchStatus(ctx: AppContext): Response {
    return jsonResponse(ctx.watch.status());
}

interface WatchStartBody {
    subnet?: unknown;
    intervalSeconds?: unknown;
    timeout?: unknown;
}

/** POST /api/watch/start|pause|resume|stop — lifecycle control, forwarded to
 *  the engine's resident watch scheduler. */
export async function handleWatchAction(action: string, request: Request, ctx: AppContext): Promise<Response> {
    if (action === "start") {
        const body = await parseBody(request).catch((): WatchStartBody => ({}));
        try {
            await ctx.watch.start(
                typeof body.subnet === "string" && body.subnet.trim() !== "" ? validatedSubnet(body.subnet) : undefined,
                { intervalSeconds: validatedInterval(body.intervalSeconds, 30), timeoutSeconds: validatedTimeout(body.timeout, 1) },
            );
        } catch (error) {
            // Local validation refusals are 400s; engine-side failures
            // (unreachable, rejected token, engine 5xx) map through the
            // central error handler instead of masquerading as bad input.
            if (error instanceof HttpError || error instanceof EngineError) throw error;
            badRequest((error as Error).message);
        }
    } else if (action === "pause") await ctx.watch.pause();
    else if (action === "resume") await ctx.watch.resume();
    else if (action === "stop") await ctx.watch.stop();
    else {
        throw new HttpError(404, "not_found", `unknown watch action '${action}'`);
    }
    return jsonResponse(ctx.watch.status());
}
