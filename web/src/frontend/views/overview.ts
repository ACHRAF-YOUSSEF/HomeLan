import { LayoutDashboard, Play, Square } from "lucide";
import type { AlertRecord } from "../../shared/types";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import { esc, iconSvg, timeAgo, toast } from "../ui";

const module: ViewModule = {
    id: "overview",
    title: "Overview",
    subtitle: "Live snapshot of the network as seen by PortWatch's scanning engine.",
    icon: LayoutDashboard,
    render(state) {
        const devices = state.devices;
        const online = devices.filter((d) => d.reachable).length;
        const blocked = devices.filter((d) => d.internetAccess === "blocked").length;
        const trusted = devices.filter((d) => d.trusted).length;

        return `
        <div class="grid cols-4">
            ${statCard("Devices", String(devices.length), online ? `${online} reachable now` : "none reachable")}
            ${statCard("Reachable", String(online), devices.length ? `${Math.round((online / devices.length) * 100)}% of registry` : "run a scan first")}
            ${statCard("Blocked", String(blocked), blocked > 0 ? "via router control" : "no internet blocks active")}
            ${statCard("Trusted", String(trusted), "devices marked by admin")}
        </div>

        <div class="grid cols-2" style="margin-top:16px">
            <div class="card">
                <h3>Monitoring</h3>
                <p class="card-sub">Continuous discovery runs the Rust engine in the background.</p>
                ${monitoringRow(state)}
                <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap">
                    <button class="btn btn-sm" data-act="ov-start">${iconSvg(Play, "", 13)} Start watch</button>
                    <button class="btn btn-sm btn-ghost" data-act="ov-stop">${iconSvg(Square, "", 13)} Stop</button>
                </div>
            </div>
            <div class="card">
                <h3>This host</h3>
                <p class="card-sub">Reported by the Rust CLI on this machine.</p>
                ${hostRow(state.info)}
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>Unknown devices</h3>
            <p class="card-sub">Discovered without a category or trust assignment. Dismissal is sticky — re-discovery never re-opens one. Detector suspicions (IP conflicts, DNS anomalies, suspicious services) live in the Security view.</p>
            ${alertsCard(state)}
        </div>

        <div class="table-wrap" style="margin-top:16px">
            <table class="data">
                <thead><tr><th></th><th>IP</th><th>Name / hostname</th><th>Vendor</th><th>Last seen</th><th>Internet</th></tr></thead>
                <tbody>
                    ${devices.slice(0, 10).map((d) => `
                        <tr>
                            <td><span class="dot ${d.reachable ? "online" : d.internetAccess === "blocked" ? "blocked" : "offline"}"></span></td>
                            <td class="mono">${esc(d.ip)}</td>
                            <td>${d.name ? esc(d.name) : d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}</td>
                            <td>${d.vendor ? esc(d.vendor) : `<span class="dim">unknown OUI</span>`}</td>
                            <td class="dim">${timeAgo(d.lastSeen)}</td>
                            <td>${internetBadge(d.internetAccess)}</td>
                        </tr>`).join("") || `<tr><td colspan="6" class="empty dim">No devices yet — run a discovery scan from the Network Scanner.</td></tr>`}
                </tbody>
            </table>
        </div>`;
    },

    bind(root) {
        root.querySelector('[data-act="ov-start"]')?.addEventListener("click", async () => {
            try {
                await store.request<unknown>("/api/v1/watch/start", { method: "POST", body: {} });
                toast("Watch started");
                await store.bootstrap().catch(() => store.refreshDevices());
            } catch (error) { toast((error as Error).message, "error"); }
        });
        root.querySelector('[data-act="ov-stop"]')?.addEventListener("click", async () => {
            try {
                await store.request<unknown>("/api/v1/watch/stop", { method: "POST" });
                toast("Watch stopped");
                await store.refreshDevices();
            } catch (error) { toast((error as Error).message, "error"); }
        });
        for (const button of root.querySelectorAll<HTMLButtonElement>('[data-act="alert-dismiss"]')) {
            button.addEventListener("click", async () => {
                const id = button.dataset.id ?? "";
                try {
                    const updated = await store.request<AlertRecord>(`/api/v1/alerts/${id}/dismiss`, { method: "POST" });
                    store.applyAlert(updated); // server broadcast applies the same idempotent upsert
                    toast(`Dismissed alert #${id}`);
                } catch (error) { toast((error as Error).message, "error"); }
            });
        }
    },
};

function statCard(label: string, value: string, sub: string): string {
    return `<div class="card"><div class="stat"><span class="value">${esc(value)}</span><span class="unit">${esc(label)}</span></div><div class="card-sub" style="margin:6px 0 0">${esc(sub)}</div></div>`;
}

/**
 * Open unknown-device alerts (model v2, commit W). The card keeps to its
 * label: only the unknown_device kind lives here — detector suspicions
 * (ip_conflict, rogue_dhcp, dns_anomaly, suspicious_service) belong to the
 * Security view, and mixing them under "Unknown devices" would mislabel
 * findings the discovery detector never raised. The IP column resolves the
 * device row live for device-keyed alerts (a DHCP move updates it); the
 * message is the evidence snapshot frozen at raise time.
 */
function alertsCard(state: Parameters<typeof module.render>[0]): string {
    const open = state.alerts.filter((a) => a.status === "open" && a.kind === "unknown_device");
    if (open.length === 0) {
        return `<p class="dim" style="margin:0">No open alerts — every discovered device carries a category or trust assignment.</p>`;
    }
    return `<table class="data">
        <thead><tr><th>Subject</th><th>Detail</th><th>Raised</th><th></th></tr></thead>
        <tbody>
            ${open.map((a) => `
                <tr>
                    <td class="mono">${esc(a.deviceIp ?? a.targetLabel)}</td>
                    <td class="dim">${a.confidence ? `<span class="badge" title="heuristic confidence">${esc(a.confidence)}</span> ` : ""}${esc(a.message)}</td>
                    <td class="dim">${timeAgo(a.createdAt)}</td>
                    <td><button class="btn btn-sm btn-ghost" data-act="alert-dismiss" data-id="${a.id}">Dismiss</button></td>
                </tr>`).join("")}
        </tbody>
    </table>`;
}

function monitoringRow(state: Parameters<typeof module.render>[0]): string {
    const watch = state.watch;
    if (!watch) return `<p class="dim">status unavailable</p>`;
    const phaseBadge =
        watch.phase === "running" ? `<span class="badge online">running</span>`
        : watch.phase === "paused" ? `<span class="badge warn">paused</span>`
        : `<span class="badge">stopped</span>`;
    return `
        <p style="margin:6px 0 0">${phaseBadge} ${watch.subnet ? `<span class="mono dim">${esc(watch.subnet)}</span>` : ""}</p>
        <p class="card-sub" style="margin:4px 0 0">
            interval ${esc(String(watch.intervalSeconds ?? "—"))}s · last scan ${esc(timeAgo(watch.lastScanAt))}
            ${watch.lastError ? `<br><span style="color:var(--err)">last error: ${esc(watch.lastError)}</span>` : ""}
        </p>`;
}

function hostRow(state: Parameters<typeof module.render>[0]["info"]): string {
    if (!state) return `<p class="dim">host info unavailable (Rust CLI not reachable?)</p>`;
    const rows: Array<[string, string]> = [
        ["Local IP", state.localIp ?? "—"],
        ["Gateway", state.gateway ? `${state.gateway.address} (${state.gateway.interface})` : "none detected"],
        ...state.interfaces.slice(0, 4).map((i) => [i.name, i.address] as [string, string]),
    ];
    return `<table class="data" style="font-size:12.5px"><tbody>${rows.map(([k, v]) => `<tr><td class="dim">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join("")}</tbody></table>`;
}

function internetBadge(state: string): string {
    if (state === "blocked") return `<span class="badge blocked">blocked</span>`;
    if (state === "online") return `<span class="badge ok">online</span>`;
    return `<span class="badge">unknown</span>`;
}

export default module;