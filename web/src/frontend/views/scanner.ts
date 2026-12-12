import { Radar, RefreshCw } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DiscoverResult } from "../../shared/types";
import { esc, fmtDateTime, iconSvg, toast } from "../ui";

const module: ViewModule = {
    id: "scanner",
    title: "Network Scanner",
    subtitle: "One-shot discovery sweeps executed by the Rust engine (ARP/ICMP/TCP probing on your local link).",
    icon: Radar,
    render(state) {
        const suggested = state.info?.interfaces[0]?.address ? suggestSubnet(state.info.interfaces[0]) : "192.168.1.0/24";
        return `
        <div class="card">
            <h3>Discovery sweep</h3>
            <p class="card-sub">Results merge into the device registry; history is kept by the CLI itself.</p>
            <form class="row" data-act="scan-form">
                <div class="field" style="flex:1;min-width:200px;margin:0">
                    <label for="subnet">Subnet (CIDR)</label>
                    <input id="subnet" name="subnet" class="input mono" value="${esc(suggested)}" required />
                </div>
                <div class="field" style="width:120px;margin:0">
                    <label for="timeout">Timeout (s)</label>
                    <input id="timeout" name="timeout" class="input" type="number" min="0.05" max="60" step="0.05" value="1" />
                </div>
                <button class="btn btn-primary" type="submit" data-act="scan-btn">${iconSvg(Radar, "", 14)} Scan</button>
            </form>
        </div>

        <div id="scan-result" style="margin-top:16px">${resultCard(null)}</div>`;
    },

    bind(root) {
        root.querySelector<HTMLFormElement>('[data-act="scan-form"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const form = new FormData(event.target as HTMLFormElement);
            const resultBox = root.querySelector<HTMLElement>("#scan-result");
            if (!resultBox) return;

            const button = root.querySelector<HTMLButtonElement>('[data-act="scan-btn"]');
            if (button) { button.disabled = true; button.innerHTML = `<span class="spinner"></span> Scanning…`; }

            try {
                const result = await store.request<DiscoverResult>("/api/v1/discover", {
                    method: "POST",
                    body: { subnet: String(form.get("subnet") ?? ""), timeout: Number(form.get("timeout") || 1) },
                });
                resultBox.innerHTML = resultCard(result);
                toast(`${result.device_count} device(s) found on ${result.subnet}`, "success");
            } catch (error) {
                resultBox.innerHTML = `<div class="notice err">${esc((error as Error).message)}</div>`;
            } finally {
                if (button) { button.disabled = false; button.innerHTML = `${iconSvg(Radar, "", 14)} Scan`; }
            }
        });
    },
};

function suggestSubnet(iface: { address?: string | null; netmask?: string | null }): string {
    // Mirrors the server-side derivation so the UI suggests the same range.
    if (!iface.address || !iface.netmask) return "192.168.1.0/24";
    const toInt = (ip: string) => ip.split(".").map(Number).reduce((a, b) => (a * 256 + b) >>> 0);
    const bits = iface.netmask.split(".").reduce((n, o) => n + Number(o).toString(2).padStart(8, "0").split("").filter((c) => c === "1").length, 0);
    if (bits < 1 || bits > 32) return "192.168.1.0/24";
    const network = (toInt(iface.address) & toInt(iface.netmask)) >>> 0;
    return [((network >>> 24) & 255), ((network >>> 16) & 255), ((network >>> 8) & 255), (network & 255)].join(".") + `/${bits}`;
}

function resultCard(result: DiscoverResult | null): string {
    if (!result) return `<p class="dim">Run a sweep to see results here.</p>`;
    const changes = result.changes_since_previous_scan;
    return `
        <div class="card">
            <h3>${esc(result.subnet)}</h3>
            <p class="card-sub">${esc(fmtDateTime(result.scanned_at))} · ${esc(String(result.device_count))} device(s)${changes ? ` · +${changes.added.length} added / −${changes.removed.length} removed since previous scan` : ""}</p>
        </div>
        <div class="table-wrap" style="margin-top:12px">
            <table class="data"><thead><tr><th>IP</th><th>Hostname</th><th>MAC</th></tr></thead><tbody>
                ${result.devices.map((d) => `
                    <tr>
                        <td class="mono">${esc(d.ip)}</td>
                        <td>${d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}</td>
                        <td class="mono dim">${esc(d.mac ?? "—")}</td>
                    </tr>`).join("") || `<tr><td colspan="3" class="empty dim">no devices responded</td></tr>`}
            </tbody></table>
        </div>`;
}

export default module;