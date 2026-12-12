import { Ban, Laptop, Lock, PencilLine, Plus, Trash2, Unlock, Users } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DeviceRecord } from "../../shared/types";
import { confirmModal, esc, formModal, iconSvg, timeAgo, toast } from "../ui";

let filter = "";
let lastDevicesHtml = "";

function rowActions(d: DeviceRecord, canControl: boolean): string {
    const blocked = d.internetAccess === "blocked";
    return `<td style="white-space:nowrap">
        <button class="btn btn-sm btn-ghost" data-act="dev-edit" data-ip="${esc(d.ip)}" title="Edit metadata">${iconSvg(PencilLine, "", 13)}</button>
        ${canControl ? `
            ${blocked
                ? `<button class="btn btn-sm btn-ghost" data-act="dev-unblock" data-ip="${esc(d.ip)}" title="Restore internet access">${iconSvg(Unlock, "", 13)}</button>`
                : `<button class="btn btn-sm btn-ghost" data-act="dev-block" data-ip="${esc(d.ip)}" title="Block internet access (router only; device stays on LAN)">${iconSvg(Ban, "", 13)}</button>`}
        ` : ""}
    </td>`;
}

const module: ViewModule = {
    id: "devices",
    title: "Devices",
    subtitle: "Every host PortWatch has ever seen. Offline ≠ deleted: absence from one sweep is weak evidence.",
    icon: Laptop,
    render(state) {
        const devices = state.devices.filter((d) => {
            if (!filter) return true;
            const f = filter.toLowerCase();
            return d.ip.includes(f) || (d.hostname ?? "").toLowerCase().includes(f) || (d.name ?? "").toLowerCase().includes(f) || (d.vendor ?? "").toLowerCase().includes(f);
        });

        const canControl = Boolean(state.router?.capabilities?.internetControl);

        lastDevicesHtml = devices.map((d) => `
            <tr class="clickable">
                <td><span class="dot ${d.reachable ? "online" : d.internetAccess === "blocked" ? "blocked" : "offline"}"></span></td>
                <td class="mono">${esc(d.ip)}</td>
                <td>${d.name ? esc(d.name) : d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}</td>
                <td class="mono dim">${esc(d.mac ?? "—")}</td>
                <td>${d.vendor ? esc(d.vendor) + ` <span class="badge" title="heuristic OUI lookup">est.</span>` : `<span class="dim">—</span>`}</td>
                <td><span class="badge">${esc(d.category)}</span></td>
                <td>${d.trusted ? iconSvg(Lock, "", 13) + `<span class="badge ok">trusted</span>` : `<span class="dim">—</span>`}</td>
                <td>${internetBadge(d.internetAccess)}${d.blockReason ? `<div class="dim" style="font-size:11px">${esc(d.blockReason)}</div>` : ""}</td>
                <td class="dim">${timeAgo(d.lastSeen)}</td>
                ${rowActions(d, canControl)}
            </tr>`).join("");

        return `
        <div class="row" style="margin-bottom:14px">
            <div style="flex:1;min-width:220px">
                <input class="input" id="dev-search" placeholder="Filter by IP, name, vendor…" value="${esc(filter)}" />
            </div>
            ${canControl ? "" : `<span class="badge warn" title="internet control requires a configured router with firewall support">${iconSvg(Ban, "", 12)} control unavailable</span>`}
        </div>
        <div class="table-wrap">
            <table class="data"><thead><tr>
                <th></th><th>IP</th><th>Name</th><th>MAC</th><th>Vendor</th><th>Category</th><th>Trust</th><th>Internet</th><th>Last seen</th><th></th>
            </tr></thead><tbody id="dev-tbody">${lastDevicesHtml || `<tr><td colspan="10" class="empty dim">no devices match — run a scan</td></tr>`}</tbody></table>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Users, "", 15)} Groups</h3>
            <p class="card-sub">Organise devices for quick actions; membership is stored locally.</p>
            ${state.groups.length === 0 ? `<p class="dim">No groups yet.</p>` : ""}
            ${state.groups.map((g) => `
                <div style="display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--border)">
                    <strong>${esc(g.name)}</strong>
                    <span class="dim">${g.memberIps.length} member(s)</span>
                    <div class="mono dim" style="flex:1;overflow:hidden;text-overflow:ellipsis">${g.memberIps.map(esc).join(", ") || "empty"}</div>
                    <button class="btn btn-sm btn-ghost" data-act="grp-del" data-id="${esc(g.id)}" title="Delete group">${iconSvg(Trash2, "", 13)}</button>
                </div>`).join("")}
            <form class="row" style="margin-top:12px" data-act="grp-create">
                <input class="input" name="name" placeholder="New group name…" style="max-width:280px" required />
                <button class="btn btn-sm" type="submit">${iconSvg(Plus, "", 13)} Create</button>
            </form>
        </div>`;
    },

    bind(root) {
        const search = root.querySelector<HTMLInputElement>("#dev-search");
        search?.addEventListener("input", () => {
            filter = search.value; // typing suppresses store re-renders by design
            refreshTbody();
        });

        root.addEventListener("click", (event) => {
            const target = event.target as HTMLElement | null;
            const btn = target?.closest<HTMLButtonElement>("[data-act]");
            if (!btn) return;
            const ip = btn.dataset.ip ?? "";
            const act = btn.dataset.act;

            if (act === "dev-edit") void handleEdit(ip);
            else if (act === "dev-block") void handleControl(ip, "block");
            else if (act === "dev-unblock") void handleControl(ip, "unblock");
            else if (act === "grp-del") {
                void store.request<unknown>(`/api/v1/groups/${encodeURIComponent(btn.dataset.id ?? "")}`, { method: "DELETE" })
                    .then(() => { toast("Group deleted"); return store.refreshDevices(); })
                    .catch((e) => toast((e as Error).message, "error"));
            }
        });

        root.querySelector<HTMLFormElement>('[data-act="grp-create"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const name = String(new FormData(event.target as HTMLFormElement).get("name") ?? "");
            try {
                await store.request<unknown>("/api/v1/groups", { method: "POST", body: { name } });
                toast("Group created");
                await store.refreshDevices();
            } catch (error) { toast((error as Error).message, "error"); }
        });
    },
};

function refreshTbody(): void {
    const tbody = document.getElementById("dev-tbody") as HTMLElement | null;
    if (!tbody) return;
    const devices = store.state.devices.filter((d) => {
        if (!filter) return true;
        const f = filter.toLowerCase();
        return d.ip.includes(f) || (d.hostname ?? "").toLowerCase().includes(f) || (d.name ?? "").toLowerCase().includes(f) || (d.vendor ?? "").toLowerCase().includes(f);
    });
    const canControl = Boolean(store.state.router?.capabilities?.internetControl);
    tbody.innerHTML = devices.map((d) => `
        <tr class="clickable">
            <td><span class="dot ${d.reachable ? "online" : d.internetAccess === "blocked" ? "blocked" : "offline"}"></span></td>
            <td class="mono">${esc(d.ip)}</td>
            <td>${d.name ? esc(d.name) : d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}</td>
            <td class="mono dim">${esc(d.mac ?? "—")}</td>
            <td>${d.vendor ? esc(d.vendor) + ` <span class="badge" title="heuristic OUI lookup">est.</span>` : `<span class="dim">—</span>`}</td>
            <td><span class="badge">${esc(d.category)}</span></td>
            <td>${d.trusted ? iconSvg(Lock, "", 13) + `<span class="badge ok">trusted</span>` : `<span class="dim">—</span>`}</td>
            <td>${internetBadge(d.internetAccess)}${d.blockReason ? `<div class="dim" style="font-size:11px">${esc(d.blockReason)}</div>` : ""}</td>
            <td class="dim">${timeAgo(d.lastSeen)}</td>
            ${rowActions(d, canControl)}
        </tr>`).join("") || `<tr><td colspan="10" class="empty dim">no devices match — run a scan</td></tr>`;
}

async function handleEdit(ip: string): Promise<void> {
    const device = store.state.devices.find((d) => d.ip === ip);
    if (!device) return;
    const values = await formModal({
        title: `Edit ${ip}`,
        confirmLabel: "Save",
        fields: [
            { name: "name", label: "Display name (empty clears)", value: device.name ?? "", placeholder: device.hostname ?? "" },
            { name: "category", label: "Category", type: "text", options: ["computer", "smartphone", "tablet", "printer", "iot", "router", "unknown"].map((v) => ({ value: v, label: v })), value: device.category },
            { name: "trusted", label: "Trusted device", type: "checkbox", value: device.trusted },
        ],
    });
    if (!values) return;
    try {
        await store.request<unknown>(`/api/v1/devices/${encodeURIComponent(ip)}`, { method: "PATCH", body: values });
        toast("Device updated");
        await store.refreshDevices();
    } catch (error) { toast((error as Error).message, "error"); }
}

async function handleControl(ip: string, action: "block" | "unblock"): Promise<void> {
    const device = store.state.devices.find((d) => d.ip === ip);
    const ok = await confirmModal({
        title: `${action === "block" ? "Block" : "Unblock"} internet access?`,
        danger: action === "block",
        confirmLabel: action === "block" ? "Block internet" : "Restore access",
        body: `
            <p>This affects <strong>${esc(device?.name ?? device?.hostname ?? ip)}</strong> (<span class="mono">${esc(ip)}</span>).</p>
            ${action === "block"
                ? `<p style="margin-top:8px">This blocks the device's <strong>internet access only</strong> through the router — it remains connected to your LAN. The action is logged in the audit trail.</p>`
                : `<p style="margin-top:8px">The block will be removed via the router and the result logged.</p>`}`,
    });
    if (!ok) return;
    try {
        await store.request<unknown>(`/api/v1/control/${action}`, { method: "POST", body: { ip, confirm: true } });
        toast(action === "block" ? "Internet access blocked (router applied)" : "Block removed", "success");
        await store.refreshDevices();
    } catch (error) { toast((error as Error).message, "error", 6000); }
}

function internetBadge(state: string): string {
    if (state === "blocked") return `<span class="badge blocked">blocked</span>`;
    if (state === "online") return `<span class="badge ok">online</span>`;
    return `<span class="badge">unknown</span>`;
}

export default module;