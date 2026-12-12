import { Activity } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { RouterCapabilities, TrafficSample } from "../../shared/types";
import { esc, fmtBytes, iconSvg } from "../ui";

const module: ViewModule = {
    id: "bandwidth",
    title: "Bandwidth",
    subtitle: "Per-client traffic measurements. Shown only when the connected router exposes real statistics.",
    icon: Activity,
    render(state) {
        const caps = state.router?.capabilities;

        if (!state.router?.configured) {
            return `
                <div class="notice">
                    No router is connected yet. Bandwidth visualisation requires a management interface that reports per-client traffic —
                    configure one under <strong>Router Settings</strong>, then return here.
                </div>`;
        }

        if (!caps?.trafficStats) {
            return `
                <div class="notice warn">
                    <strong>Traffic statistics: unavailable on this router.</strong><br />
                    ${esc(state.router.message ?? "The connected device does not expose per-client traffic counters.")}
                    PortWatch never fabricates bandwidth numbers; when a provider with real statistics is configured, this view will populate automatically.
                </div>
                ${capabilityTable(caps)}
                <div class="notice" style="margin-top:16px">
                    Bandwidth <strong>limits</strong> are a separate capability (${caps?.bandwidthLimit ? "supported" : "not supported by this firmware"}).
                    Scheduling of block/unblock actions lives under <strong>Monitoring → Scheduled actions</strong>.
                </div>`;
        }

        // Supported path (future providers): render live samples.
        return `
            <div class="card"><h3>Samples</h3><p class="card-sub">Refreshed from the router on view open.</p><div id="bw-body"><span class="spinner"></span> loading…</div></div>`;
    },

    bind(root) {
        if (store.state.router?.capabilities?.trafficStats) void loadSamples(root);
    },
};

function capabilityTable(caps: RouterCapabilities | null | undefined): string {
    const rows: Array<[string, boolean]> = [
        ["Client discovery", Boolean(caps?.clients)],
        ["Traffic statistics", Boolean(caps?.trafficStats)],
        ["Internet-access control", Boolean(caps?.internetControl)],
        ["Bandwidth limiting", Boolean(caps?.bandwidthLimit)],
    ];
    return `<div class="table-wrap"><table class="data"><thead><tr><th>Capability</th><th>Status</th></tr></thead><tbody>
        ${rows.map(([label, ok]) => `<tr><td>${esc(label)}</td><td>${ok ? `<span class="badge ok">supported</span>` : `<span class="badge">unavailable</span>`}</td></tr>`).join("")}
    </tbody></table></div>`;
}

async function loadSamples(root: Element): Promise<void> {
    const body = root.querySelector<HTMLElement>("#bw-body");
    if (!body) return;
    try {
        // The provider returns a single cumulative snapshot (or null when the
        // capability reports nothing); tolerate arrays too in case that changes.
        const raw = await store.request<{ samples: unknown }>("/api/v1/bandwidth");
        const samples: TrafficSample[] = Array.isArray(raw.samples) ? (raw.samples as TrafficSample[])
            : raw.samples && typeof raw.samples === "object" ? [raw.samples as TrafficSample]
            : [];
        if (samples.length === 0) {
            body.innerHTML = `<p class="dim">No traffic samples returned by the router.</p>`;
            return;
        }
        const latestByClient = new Map<string, TrafficSample>();
        for (const s of samples) latestByClient.set(s.clientId ?? "unknown", s);
        body.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Client</th><th>Received</th><th>Sent</th><th>Total</th></tr></thead><tbody>
            ${[...latestByClient.values()].map((s) => `
                <tr><td class="mono">${esc(s.clientId ?? "unknown")}</td><td>${esc(fmtBytes(s.receivedBytes))}</td><td>${esc(fmtBytes(s.sentBytes))}</td><td>${esc(fmtBytes(s.receivedBytes + s.sentBytes))}</td></tr>`).join("")}
        </tbody></table></div>
        <p class="card-sub" style="margin-top:8px">Counters are cumulative snapshots from the router; PortWatch does not interpolate between samples.</p>`;
    } catch (error) {
        body.innerHTML = `<div class="notice err">${esc((error as Error).message)}</div>`;
    }
}

export default module;