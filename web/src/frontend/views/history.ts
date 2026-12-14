import { History } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import { sparkline } from "../components/charts";
import type { HistoryScan } from "../../shared/types";
import { esc, fmtDateTime } from "../ui";

let subnetFilter = "";
const expanded = new Set<number>(); // indexes into the *filtered* list

function filtered(): HistoryScan[] {
    return store.state.history.filter((s) => !subnetFilter || s.subnet === subnetFilter).slice(0, 40);
}

function chevron(open: boolean): string {
    return `<span style="display:inline-block;transform:rotate(${open ? "90deg" : "0deg"});transition:transform .15s;color:var(--text-faint)">›</span>`;
}

function rowsHtml(): string {
    const scans = filtered();
    if (scans.length === 0) return `<tr><td colspan="5" class="empty dim">no history recorded yet (or the history file is unreadable)</td></tr>`;
    return scans.map((scan, i) => `
        <tr class="clickable" data-act="hist-toggle" data-i="${i}">
            <td style="width:20px">${chevron(expanded.has(i))}</td>
            <td>${esc(fmtDateTime(scan.timestamp))}</td>
            <td class="mono">${esc(scan.subnet)}</td>
            <td><span class="badge">${scan.devices.length}</span></td>
            <td class="dim">${esc(scan.devices[0]?.ip ?? "—")}${scan.devices[0]?.hostname ? ` · ${esc(scan.devices[0].hostname)}` : ""}</td>
        </tr>` + (expanded.has(i) ? expansionRow(scan) : "")).join("");
}

function expansionRow(scan: HistoryScan): string {
    const chips = scan.devices.length === 0
        ? `<span class="dim">no devices responded in this sweep</span>`
        : scan.devices.map((d) => `<span class="badge mono" style="margin:3px">${esc(d.ip)}${d.hostname ? ` · ${esc(d.hostname)}` : ""}</span>`).join("");
    return `<tr data-expansion="1"><td colspan="5" style="background:#191c22;padding:12px 18px">${chips}</td></tr>`;
}

const module: ViewModule = {
    id: "history",
    title: "Scan History",
    subtitle: "Sweeps recorded by the Rust engine's history file, newest first. Click a row to expand its device list.",
    icon: History,
    render(state) {
        const subnets = [...new Set(state.history.map((s) => s.subnet))];
        const totalsOverTime = [...filtered().slice(-20).reverse()].map((s) => s.devices.length);

        return `
        <div class="row" style="margin-bottom:14px">
            <select class="input" id="hist-subnet" aria-label="Filter history by subnet" style="max-width:260px">
                <option value="">All subnets</option>
                ${subnets.map((s) => `<option value="${esc(s)}" ${s === subnetFilter ? "selected" : ""}>${esc(s)}</option>`).join("")}
            </select>
            <span class="badge">${filtered().length} sweep(s)</span>
        </div>

        <div class="card">
            <h3>Device count over time</h3>
            ${sparkline(totalsOverTime)}
        </div>

        <div class="table-wrap" style="margin-top:16px">
            <table class="data">
                <thead><tr><th></th><th>When</th><th>Subnet</th><th>Devices</th><th>Newest entry</th></tr></thead>
                <tbody id="hist-tbody">${rowsHtml()}</tbody>
            </table>
        </div>`;
    },

    bind(root) {
        root.querySelector<HTMLSelectElement>("#hist-subnet")?.addEventListener("change", (event) => {
            subnetFilter = (event.target as HTMLSelectElement).value;
            expanded.clear();
            redraw();
        });

        root.querySelector<HTMLElement>("#hist-tbody")?.addEventListener("click", (event) => {
            const row = (event.target as HTMLElement | null)?.closest<HTMLTableRowElement>("[data-act='hist-toggle']");
            if (!row) return;
            const i = Number(row.dataset.i ?? -1);
            if (i < 0) return;
            expanded.has(i) ? expanded.delete(i) : expanded.add(i);
            redraw();
        });
    },
};

function redraw(): void {
    const tbody = document.getElementById("hist-tbody");
    if (tbody) tbody.innerHTML = rowsHtml();
}

export default module;
