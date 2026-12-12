import { Plug } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { PortScanResult } from "../../shared/types";
import { esc, iconSvg, toast } from "../ui";

const module: ViewModule = {
    id: "ports",
    title: "Port Scanner",
    subtitle: "Targeted TCP port checks against a single host, through the Rust engine.",
    icon: Plug,
    render() {
        return `
        <div class="card">
            <h3>Port scan</h3>
            <p class="card-sub">Up to 64 ports per request. Open results are attached to the device record when known.</p>
            <form class="row" data-act="ports-form">
                <div class="field" style="flex:1;min-width:180px;margin:0">
                    <label for="host">Host (IP or hostname)</label>
                    <input id="host" name="host" class="input mono" placeholder="192.168.1.10" required />
                </div>
                <div class="field" style="flex:2;min-width:240px;margin:0">
                    <label for="ports">Ports (comma-separated)</label>
                    <input id="ports" name="ports" class="input mono" placeholder="22,80,443,3389,5000" value="22,80,443" required />
                </div>
                <div class="field" style="width:110px;margin:0">
                    <label for="timeout">Timeout (s)</label>
                    <input id="timeout" name="timeout" class="input" type="number" min="0.05" max="60" step="0.05" value="1" />
                </div>
                <button class="btn btn-primary" type="submit" data-act="ports-btn">${iconSvg(Plug, "", 14)} Scan</button>
            </form>
        </div>

        <div id="ports-result" style="margin-top:16px"><p class="dim">Results appear here.</p></div>`;
    },

    bind(root) {
        root.querySelector<HTMLFormElement>('[data-act="ports-form"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const form = new FormData(event.target as HTMLFormElement);
            const box = root.querySelector<HTMLElement>("#ports-result");
            const button = root.querySelector<HTMLButtonElement>('[data-act="ports-btn"]');
            if (!box) return;

            if (button) { button.disabled = true; button.innerHTML = `<span class="spinner"></span> Scanning…`; }
            try {
                const result = await store.request<PortScanResult>("/api/v1/ports", {
                    method: "POST",
                    body: { host: String(form.get("host")), ports: String(form.get("ports")), timeout: Number(form.get("timeout") || 1) },
                });
                box.innerHTML = resultCard(result);
                toast(`${result.open_count} open port(s) on ${result.host}`, result.open_count > 0 ? "info" : "success");
            } catch (error) {
                box.innerHTML = `<div class="notice err">${esc((error as Error).message)}</div>`;
            } finally {
                if (button) { button.disabled = false; button.innerHTML = `${iconSvg(Plug, "", 14)} Scan`; }
            }
        });
    },
};

function resultCard(result: PortScanResult): string {
    const cells = result.results.map((r) => `
        <div class="card" style="padding:10px;text-align:center;${r.open ? "border-color:rgba(52,211,153,.5)" : ""}">
            <div class="mono" style="font-size:16px;font-weight:700">${esc(String(r.port))}</div>
            <span class="badge ${r.open ? "ok" : ""}">${r.open ? "open" : "closed"}</span>
        </div>`).join("");

    return `
        <div class="card">
            <h3>${esc(result.host)}</h3>
            <p class="card-sub">${esc(String(result.open_count))} open of ${esc(String(result.results.length))} scanned · took ${esc(String(result.duration_ms))}ms</p>
        </div>
        <div class="grid cols-4" style="margin-top:12px">${cells}</div>`;
}

export default module;