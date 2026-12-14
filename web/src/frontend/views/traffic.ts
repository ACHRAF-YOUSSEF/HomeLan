import { ArrowLeftRight, Database, Eye, Play, Radar, Radio, RefreshCw, Square } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { TrafficCaptureSnapshot, TrafficFlowRow, TrafficFlowsResponse, TrafficStatus } from "../../shared/types";
import { esc, fmtBytes, fmtDateTime, iconSvg, toast } from "../ui";

/**
 * Traffic view (commit V): capture control through the engine, the flow
 * mirror's health, the flows themselves (read from Homelan's SQLite mirror —
 * never a live probe), the capture-source registry, and the §18 visibility
 * limits kept verbatim in view at all times.
 *
 * Honesty rules this view enforces in its wording:
 *  * unicast between other devices is NOT visible without SPAN — stated
 *    per the audit §18, never implied otherwise by an empty flows table;
 *  * the service column is a port-based guess, labelled as such;
 *  * interface totals are never divided into per-device bandwidth;
 *  * flows exist only while a capture runs; the mirror outlives restarts but
 *    holds only what was actually captured;
 *  * cached registry state is labelled a cache, never a current claim.
 */

// Flows browsing state lives outside render() so live re-renders (which
// rebuild .view from store state) never wipe a loaded page — same pattern
// as the DNS query log.
interface FlowsPage {
    flows: TrafficFlowRow[];
    error: string | null;
    loading: boolean;
    /** True when fewer rows came back than requested — nothing more to load. */
    exhausted: boolean;
}
let flowsPage: FlowsPage | null = null;
let flSrcIp = "";
let flDstIp = "";
let flProto = "";
let flLimit = 500;

const FLOW_LIMITS: Array<[number, string]> = [
    [100, "100 rows"],
    [500, "500 rows"],
    [2000, "2 000 rows"],
    [5000, "5 000 rows (engine max)"],
];

/**
 * The visibility limits, stated verbatim (audit §18: the UI states them per
 * capture source; interface counters are never divided into per-device
 * bandwidth). These are limitations of capture on a switched LAN — no
 * software claim can make unicast between other devices visible, and
 * Homelan never claims it does.
 */
const TRAFFIC_VISIBILITY_HTML = `
    <p class="card-sub">What engine capture on this host <strong>can and cannot see</strong> — fixed by the deployment topology (audit §18) and always shown:</p>
    <ul style="margin:4px 0 10px 18px;font-size:13px;color:var(--text-dim)">
        <li>on a <strong>switched LAN</strong>, capture observes <strong>broadcast and multicast</strong> frames and <strong>this host's own unicast</strong> traffic only;</li>
        <li><strong>unicast between two other devices is NOT visible</strong> — the switch delivers those frames only to their own ports. Seeing them would require SPAN/TAP port mirroring on the gateway, which this deployment profile does not have. An empty or sparse flows table is this limitation, <em>not</em> evidence that devices are idle;</li>
        <li>flow rows are <strong>session aggregates from while a capture was running</strong>. The engine never persists; Homelan's mirror survives restarts but holds only what was actually captured, pruned after the retention window;</li>
        <li>the <strong>service</strong> column is a <strong>port-based guess</strong> — never authoritative identification;</li>
        <li>interface counters are <strong>never divided into per-device bandwidth</strong> — totals cannot be honestly attributed per device from capture visibility alone.</li>
    </ul>`;

const module: ViewModule = {
    id: "traffic",
    title: "Traffic",
    subtitle: "Capture what this host can actually see, mirror the flows honestly, and keep the visibility limits in view.",
    icon: Radar,

    render(state) {
        const t = state.traffic;
        if (!t) return `<p class="dim">loading…</p>`;

        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(Radar, "", 15)} Capture</h3>
                ${captureBlock(t)}
            </div>
            <div class="card">
                <h3>${iconSvg(Database, "", 15)} Flow mirror</h3>
                ${mirrorBlock(t)}
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Eye, "", 15)} Visibility limits</h3>
            ${TRAFFIC_VISIBILITY_HTML}
            <p class="mono dim" style="font-size:12px">engine: “${esc(t.visibilityNote)}”</p>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(ArrowLeftRight, "", 15)} Flows</h3>
            <p class="card-sub">Read from Homelan's own mirror — never a live engine probe. Rows exist only for what a capture actually observed; remember the switched-LAN limits above before reading anything into their absence.</p>
            ${flowsBlock()}
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Radio, "", 15)} Capture sources</h3>
            <p class="card-sub">A registry of the capture sources Homelan has actually talked to — a status cache for offline display, never a log and never a claim of current capture.</p>
            ${sourcesBlock(t)}
        </div>`;
    },

    bind(root) {
        root.querySelector('[data-act="traffic-refresh"]')?.addEventListener("click", () => void store.refreshTraffic());
        root.querySelector('[data-act="tc-start"]')?.addEventListener("click", () => void startCapture(root));
        root.querySelector('[data-act="tc-stop"]')?.addEventListener("click", () => void stopCapture());
        root.querySelector('[data-act="flows-load"]')?.addEventListener("click", () => void loadFlows(root));

        const srcInput = root.querySelector<HTMLInputElement>("#fl-src");
        srcInput?.addEventListener("input", () => { flSrcIp = srcInput.value; });
        const dstInput = root.querySelector<HTMLInputElement>("#fl-dst");
        dstInput?.addEventListener("input", () => { flDstIp = dstInput.value; });
        const protoInput = root.querySelector<HTMLInputElement>("#fl-proto");
        protoInput?.addEventListener("input", () => { flProto = protoInput.value; });
        const limitSelect = root.querySelector<HTMLSelectElement>("#fl-limit");
        limitSelect?.addEventListener("change", () => { flLimit = Number(limitSelect.value); });
    },
};

// ---------------------------------------------------------------------------
// Capture control card
// ---------------------------------------------------------------------------

function captureBlock(t: TrafficStatus): string {
    if (!t.engineConfigured) {
        return `<p class="dim">The engine command API is not configured — set <span class="mono">HOMELAN_ENGINE_URL</span> and <span class="mono">HOMELAN_ENGINE_TOKEN</span> (≥16 chars) for the dashboard, then restart it. Capture control and flow ingestion need the engine; nothing is simulated until then.</p>`;
    }

    const live = t.capture;
    const badge = live === null
        ? `<span class="badge warn">engine unreachable</span>`
        : live.running
          ? `<span class="badge ok">capturing</span>`
          : `<span class="badge">stopped</span>`;

    const errorLine = live === null && t.captureError !== null
        ? `<p style="color:var(--err);font-size:12.5px">${esc(t.captureError)}</p>`
        : "";

    // The registry cache: last-known engine state, explicitly a cache.
    const cacheLine = live === null && t.lastKnown !== null
        ? `<p class="card-sub">last known state (cached ${t.lastKnownAt ? esc(fmtDateTime(t.lastKnownAt)) : "at an unknown time"} — ${t.lastKnown.running ? "capture was running" : "capture was stopped"}; a cache for offline display, not a current claim)</p>`
        : "";

    const stats = live !== null && live.running ? captureStats(live) : "";

    return `
        <p>${badge} <button class="btn btn-sm btn-ghost" type="button" data-act="traffic-refresh" title="Re-read the engine's capture state">${iconSvg(RefreshCw, "", 12)} Refresh</button></p>
        ${errorLine}
        ${cacheLine}
        ${stats}
        <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
        <div class="field">
            <label for="tc-interface">Interface <span class="dim">(blank = the engine's default)</span></label>
            <input id="tc-interface" class="input mono" placeholder="e.g. eth0" autocomplete="off" />
        </div>
        <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
            ${live?.running
              ? `<button class="btn btn-sm btn-danger" type="button" data-act="tc-stop">${iconSvg(Square, "", 12)} Stop capture</button>`
              : `<button class="btn btn-sm btn-primary" type="button" data-act="tc-start">${iconSvg(Play, "", 12)} Start capture</button>`}
        </div>
        <p class="card-sub" style="margin-top:8px">Starting requires <span class="mono">CAP_NET_RAW</span> in the engine container — the single approved capability exception (audit §10). Refusals (unknown interface, missing capability) surface with the engine's own message; nothing is faked.</p>`;
}

function captureStats(s: TrafficCaptureSnapshot): string {
    return `<div class="table-wrap"><table class="data"><tbody>
        <tr><td>interface</td><td class="mono">${esc(s.interface ?? "(engine default)")}</td></tr>
        <tr><td>started</td><td class="mono dim">${esc(fmtDateTime(s.started_at))}</td></tr>
        <tr><td>frames</td><td class="mono">${s.frames_seen} seen · ${s.frames_dropped} dropped · ${s.parse_errors} parse errors</td></tr>
        <tr><td>flows</td><td class="mono">${s.flows} active · ${s.flows_evicted} evicted · table max ${s.max_flows}</td></tr>
    </tbody></table></div>`;
}

async function startCapture(root: Element): Promise<void> {
    const interfaceName = (root.querySelector<HTMLInputElement>("#tc-interface")?.value ?? "").trim();
    try {
        const body: Record<string, unknown> = interfaceName ? { interface: interfaceName } : {};
        const { status } = await store.request<{ status: TrafficCaptureSnapshot }>("/api/v1/traffic/capture/start", { method: "POST", body });
        if (status.running) toast(`Capture running on ${status.interface ?? "the engine's default interface"}`, "success", 5000);
        else toast("The engine accepted the request but reports capture not running — check the engine log", "error", 8000);
    } catch (error) {
        toast((error as Error).message, "error", 9000);
    }
    await store.refreshTraffic();
}

async function stopCapture(): Promise<void> {
    try {
        const { status } = await store.request<{ status: TrafficCaptureSnapshot }>("/api/v1/traffic/capture/stop", { method: "POST" });
        toast(`Capture stopped — ${status.flows} flow(s) were session-aggregated; the mirror keeps them`, "info", 6000);
    } catch (error) {
        // e.g. the engine's "no capture session is running" — verbatim, honest.
        toast((error as Error).message, "error", 9000);
    }
    await store.refreshTraffic();
}

// ---------------------------------------------------------------------------
// Flow mirror card
// ---------------------------------------------------------------------------

function mirrorBlock(t: TrafficStatus): string {
    const m = t.mirror;
    const loopBadge = m.running ? `<span class="badge ok">polling</span>` : `<span class="badge warn">stopped</span>`;

    const capLine = m.captureRunning === null
        ? `<p class="card-sub">No tick has observed a capture state yet.</p>`
        : m.captureRunning
          ? `<p class="card-sub">Newest tick saw the engine capture <strong>running</strong> — flows were fetched into the mirror.</p>`
          : `<p class="card-sub">Newest tick saw the engine capture <strong>not running</strong> — nothing was fetched: an idle engine is never stored as “the traffic”.</p>`;

    const reportLine = m.lastReport === null
        ? `<p class="card-sub">No ingestion tick has run yet${t.engineConfigured ? "" : " (the engine is unconfigured — the loop no-ops honestly)"}.</p>`
        : m.lastReport.ok
          ? `<p class="card-sub">Last tick: fetched ${m.lastReport.fetched} · upserted ${m.lastReport.upserted} · pruned ${m.lastReport.pruned}.</p>`
          : `<p style="color:var(--err);font-size:12.5px">Last tick failed: ${esc(m.lastReport.error ?? "unknown error")} — the previous mirror stays untouched and the next tick retries.</p>`;

    return `
        <p>${loopBadge}</p>
        ${capLine}
        ${reportLine}
        ${m.lastError !== null ? `<p style="color:var(--err);font-size:12.5px">${esc(m.lastError)}</p>` : ""}
        <p class="card-sub">${t.flowCount} flow row(s) mirrored · retention ${t.retentionDays} day(s) · ${m.insertedTotal} row(s) inserted this session</p>
        <p class="card-sub">The mirror is <strong>ingestion, not the engine's state</strong>: the engine's aggregates live in memory only, so this table is what survives a restart. It records only what captures actually observed — never a simulation.</p>
        <div style="display:flex;gap:8px;margin-top:8px">
            <button class="btn btn-sm" type="button" data-act="traffic-refresh">${iconSvg(RefreshCw, "", 12)} Refresh status</button>
        </div>`;
}

// ---------------------------------------------------------------------------
// Flows card
// ---------------------------------------------------------------------------

async function loadFlows(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#fl-box");
    if (!box) return;
    flowsPage = { flows: [], error: null, loading: true, exhausted: false };
    box.innerHTML = `<span class="spinner"></span> Loading…`;

    const params = new URLSearchParams();
    params.set("limit", String(flLimit));
    if (flSrcIp.trim()) params.set("src_ip", flSrcIp.trim());
    if (flDstIp.trim()) params.set("dst_ip", flDstIp.trim());
    if (flProto.trim()) params.set("proto", flProto.trim());

    try {
        const data = await store.request<TrafficFlowsResponse>(`/api/v1/traffic/flows?${params.toString()}`);
        flowsPage = { flows: data.flows, error: null, loading: false, exhausted: data.flows.length < flLimit };
        box.innerHTML = flowsTable(flowsPage);
    } catch (error) {
        flowsPage = { flows: [], error: (error as Error).message, loading: false, exhausted: false };
        box.innerHTML = `<div class="notice err">${esc(flowsPage.error)}</div>`;
    }
}

function flowsBlock(): string {
    return `
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
            <input id="fl-src" class="input mono" style="max-width:160px" placeholder="Source IP" value="${esc(flSrcIp)}" />
            <input id="fl-dst" class="input mono" style="max-width:160px" placeholder="Destination IP" value="${esc(flDstIp)}" />
            <input id="fl-proto" class="input mono" style="max-width:110px" placeholder="Proto (tcp…)" value="${esc(flProto)}" />
            <select id="fl-limit" aria-label="Flow limit" class="input" style="max-width:190px">
                ${FLOW_LIMITS.map(([value, label]) => `<option value="${value}" ${flLimit === value ? "selected" : ""}>${label}</option>`).join("")}
            </select>
            <button class="btn btn-sm" type="button" data-act="flows-load">Load flows</button>
        </div>
        <div id="fl-box">${flowsPage ? flowsTable(flowsPage) : `<p class="dim">Press “Load flows” to read the mirror — newest window first. No live probe is made.</p>`}</div>`;
}

function flowsTable(page: FlowsPage): string {
    if (page.loading) return `<span class="spinner"></span> Loading…`;
    if (page.error !== null) return `<div class="notice err">${esc(page.error)}</div>`;
    if (page.flows.length === 0) {
        return `<p class="dim">No mirrored flows matched. Either no capture is running yet, or the visibility limits above explain the emptiness — unicast between other devices was never visible to observe.</p>`;
    }
    const rows = page.flows.map(flowRow).join("");
    const tail = page.exhausted
        ? ""
        : `<p class="card-sub" style="margin-top:8px">Showing the newest ${page.flows.length} of up to ${flLimit} — raise the limit to see more (the engine caps its flow table; the mirror holds the rest).</p>`;
    return `<div class="table-wrap" style="max-height:480px;overflow-y:auto"><table class="data">
        <thead><tr><th>Last seen</th><th>Source</th><th>Destination</th><th>Proto</th><th>Dir</th><th title="port-based guess — never authoritative">Service</th><th>Bytes</th><th>Packets</th></tr></thead>
        <tbody>${rows}</tbody>
    </table></div>${tail}`;
}

function deviceLabel(deviceId: string | null, ip: string): string {
    const device = deviceId !== null ? store.state.devices.find((d) => d.id === deviceId) : undefined;
    const name = device?.hostname;
    if (name) return `${esc(name)} <span class="mono dim" style="font-size:11px">${esc(ip)}</span>`;
    return `<span class="mono">${esc(ip)}</span>`;
}

function flowRow(row: TrafficFlowRow): string {
    const dirTitle = "direction relative to the capture host";
    return `<tr>
        <td class="dim mono" style="font-size:12px" title="window ${esc(fmtDateTime(row.firstAt))} → ${esc(fmtDateTime(row.lastAt))}">${esc(fmtDateTime(row.lastAt))}</td>
        <td>${deviceLabel(row.srcDeviceId, row.srcIp)}</td>
        <td>${deviceLabel(row.dstDeviceId, row.dstIp)}</td>
        <td class="mono">${esc(row.proto)}</td>
        <td class="dim" title="${dirTitle}">${esc(row.direction)}</td>
        <td class="dim mono" style="font-size:12px" title="port-based guess — never authoritative identification">${esc(row.service ?? "—")}</td>
        <td class="mono">${esc(fmtBytes(row.bytes))}</td>
        <td class="mono">${row.packets}</td>
    </tr>`;
}

// ---------------------------------------------------------------------------
// Capture-source registry card
// ---------------------------------------------------------------------------

function sourcesBlock(t: TrafficStatus): string {
    if (t.sources.length === 0) {
        return `<p class="dim">No capture source has been polled yet — the registry fills once the engine answers a status request.</p>`;
    }
    const rows = t.sources.map((source) => `<tr>
        <td class="mono">${esc(source.kind)}</td>
        <td class="mono">${esc(source.interface ?? "—")}</td>
        <td>${source.active ? `<span class="badge ok">active on last poll</span>` : `<span class="badge">inactive on last poll</span>`}</td>
        <td class="dim mono" style="font-size:12px">${source.lastSeenAt ? esc(fmtDateTime(source.lastSeenAt)) : "—"}</td>
        <td class="dim mono" style="font-size:12px" title="${esc(source.error ?? "")}">${source.error ? esc(source.error) : "—"}</td>
    </tr>`).join("");
    return `<div class="table-wrap"><table class="data">
        <thead><tr><th>Kind</th><th>Interface</th><th>State</th><th>Last seen</th><th>Last error</th></tr></thead>
        <tbody>${rows}</tbody>
    </table></div>`;
}

export default module;
