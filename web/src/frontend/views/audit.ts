import { ListTree } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { AuditEntry } from "../../shared/types";
import { esc, fmtDateTime, timeAgo } from "../ui";

let query = "";
let resultFilter: "" | "ok" | "error" = "";

function visible(entries: AuditEntry[]): AuditEntry[] {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
        if (resultFilter && e.result !== resultFilter) return false;
        if (!q) return true;
        return [e.action, e.detail, e.actor, e.target?.ip ?? "", e.target?.name ?? ""].join(" ").toLowerCase().includes(q);
    });
}

function rowsHtml(entries: AuditEntry[]): string {
    if (entries.length === 0) return `<tr><td colspan="6" class="empty dim">no matching audit entries</td></tr>`;
    return entries.map((e) => `
        <tr>
            <td class="dim" style="white-space:nowrap">${esc(fmtDateTime(e.timestamp))}</td>
            <td class="mono">${esc(e.actor)}</td>
            <td><span class="badge">${esc(e.action)}</span></td>
            <td class="mono dim">${e.target ? esc(e.target.ip + (e.target.name ? ` (${e.target.name})` : "")) : "—"}</td>
            <td>${esc(e.detail)}${e.result === "error" && e.error ? `<div style="color:var(--err);font-size:11.5px">${esc(e.error)}</div>` : ""}</td>
            <td>${e.result === "ok" ? `<span class="badge ok">ok</span>` : `<span class="badge blocked">error</span>`}</td>
        </tr>`).join("");
}

const module: ViewModule = {
    id: "audit",
    title: "Audit Logs",
    subtitle: "Every control operation, rejected attempt included. Newest first; live entries stream in over SSE.",
    icon: ListTree,
    render(state) {
        return `
        <div class="row" style="margin-bottom:14px">
            <input class="input" id="audit-search" placeholder="Filter by action, IP, actor…" value="${esc(query)}" style="max-width:320px" />
            <select class="input" id="audit-result" aria-label="Filter by result" style="max-width:140px">
                <option value="" ${resultFilter === "" ? "selected" : ""}>All results</option>
                <option value="ok" ${resultFilter === "ok" ? "selected" : ""}>OK only</option>
                <option value="error" ${resultFilter === "error" ? "selected" : ""}>Errors only</option>
            </select>
            <span class="badge">${visible(state.audit).length} / ${state.audit.length} entries</span>
        </div>
        <div class="table-wrap">
            <table class="data">
                <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>Result</th></tr></thead>
                <tbody id="audit-tbody">${rowsHtml(visible(state.audit))}</tbody>
            </table>
        </div>`;
    },

    bind(root) {
        root.querySelector<HTMLInputElement>("#audit-search")?.addEventListener("input", (event) => {
            query = (event.target as HTMLInputElement).value;
            redraw();
        });
        root.querySelector<HTMLSelectElement>("#audit-result")?.addEventListener("change", (event) => {
            const value = (event.target as HTMLSelectElement).value;
            resultFilter = value === "ok" || value === "error" ? value : "";
            redraw();
        });
    },
};

function redraw(): void {
    const tbody = document.getElementById("audit-tbody");
    if (tbody) tbody.innerHTML = rowsHtml(visible(store.state.audit));
}

export default module;
