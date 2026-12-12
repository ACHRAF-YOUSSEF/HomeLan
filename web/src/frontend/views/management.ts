import { Lock, ShieldCheck, Trash2, Unlock, Users } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import { esc, formModal, iconSvg, toast } from "../ui";
import { DEVICE_CATEGORIES } from "../../shared/types";

// Single source of truth lives in shared/types (mirrors the SQLite CHECK
// from migration 004).
const CATEGORIES: readonly string[] = DEVICE_CATEGORIES;

const module: ViewModule = {
    id: "management",
    title: "Device Management",
    subtitle: "Admin-side metadata: trust flags, categories and group membership. Changes persist immediately.",
    icon: ShieldCheck,
    render(state) {
        const devices = state.devices;
        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(Users, "", 15)} Groups & membership</h3>
                <p class="card-sub">Groups organise devices for filtering and future bulk actions.</p>
                ${state.groups.length === 0 ? `<p class="dim">No groups yet — create one below.</p>` : state.groups.map((g) => `
                    <div style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-bottom:10px">
                        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
                            <strong>${esc(g.name)}</strong>
                            <span class="badge">${g.memberIps.length}</span>
                            <span style="flex:1"></span>
                            <button class="btn btn-sm btn-ghost" data-act="grp-add-open" data-id="${esc(g.id)}" title="Add member">＋</button>
                            <button class="btn btn-sm btn-ghost" data-act="grp-del" data-id="${esc(g.id)}" title="Delete group">${iconSvg(Trash2, "", 13)}</button>
                        </div>
                        ${g.memberIps.length === 0 ? `<span class="dim">empty</span>` : g.memberIps.map((ip) => `
                            <span class="badge mono" style="margin:2px">${esc(ip)}
                                <button class="btn btn-sm btn-ghost" data-act="mem-remove" data-group="${esc(g.id)}" data-ip="${esc(ip)}" style="padding:0 4px;margin-left:4px" title="Remove">×</button>
                            </span>`).join("")}
                    </div>`).join("")}
                <form class="row" data-act="grp-create">
                    <input class="input" name="name" placeholder="New group name…" style="max-width:260px" required />
                    <button class="btn btn-sm" type="submit">Create group</button>
                </form>
            </div>

            <div class="card">
                <h3>${iconSvg(Lock, "", 15)} Trust & categorisation</h3>
                <p class="card-sub">Trusted devices are highlighted everywhere; category powers filtering.</p>
                <div class="table-wrap" style="max-height:420px;overflow-y:auto">
                    <table class="data"><thead><tr><th>IP</th><th>Name</th><th>Category</th><th>Trusted</th></tr></thead><tbody>
                        ${devices.slice(0, 60).map((d) => `
                            <tr>
                                <td class="mono">${esc(d.ip)}</td>
                                <td>${d.name ? esc(d.name) : d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}</td>
                                <td>
                                    <button class="btn btn-sm btn-ghost" data-act="cat-set" data-ip="${esc(d.ip)}" data-cat="${esc(d.category)}" title="Change category">${esc(d.category)} ▾</button>
                                </td>
                                <td>
                                    ${d.trusted
                                        ? `<button class="btn btn-sm btn-ghost" data-act="trust-toggle" data-ip="${esc(d.ip)}" data-trusted="false" title="Remove trust">${iconSvg(Unlock, "", 12)} trusted</button>`
                                        : `<button class="btn btn-sm btn-ghost" data-act="trust-toggle" data-ip="${esc(d.ip)}" data-trusted="true" title="Mark trusted">${iconSvg(Lock, "", 12)} mark</button>`}
                                </td>
                            </tr>`).join("") || `<tr><td colspan="4" class="empty dim">no devices — run a scan first</td></tr>`}
                    </tbody></table>
                </div>
            </div>
        </div>`;
    },

    bind(root) {
        root.addEventListener("click", (event) => {
            const btn = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-act]");
            if (!btn) return;
            const { act } = btn.dataset;

            if (act === "trust-toggle") {
                void patch(btn.dataset.ip ?? "", { trusted: btn.dataset.trusted === "true" });
            } else if (act === "cat-set") {
                void handleCategory(btn.dataset.ip ?? "", btn.dataset.cat ?? "unknown");
            } else if (act === "grp-del") {
                void store.request<unknown>(`/api/v1/groups/${encodeURIComponent(btn.dataset.id ?? "")}`, { method: "DELETE" })
                    .then(() => { toast("Group deleted"); return store.refreshDevices(); })
                    .catch((e) => toast((e as Error).message, "error"));
            } else if (act === "mem-remove") {
                void store.request<unknown>(`/api/v1/groups/${encodeURIComponent(btn.dataset.group ?? "")}/members?ip=${encodeURIComponent(btn.dataset.ip ?? "")}`, { method: "DELETE" })
                    .then(() => { toast("Member removed"); return store.refreshDevices(); })
                    .catch((e) => toast((e as Error).message, "error"));
            } else if (act === "grp-add-open") {
                void handleAddMember(btn.dataset.id ?? "");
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

async function patch(ip: string, body: Record<string, unknown>): Promise<void> {
    try {
        await store.request<unknown>(`/api/v1/devices/${encodeURIComponent(ip)}`, { method: "PATCH", body });
        toast("Updated");
        await store.refreshDevices();
    } catch (error) { toast((error as Error).message, "error"); }
}

async function handleCategory(ip: string, current: string): Promise<void> {
    const values = await formModal({
        title: `Category for ${ip}`,
        fields: [{ name: "category", label: "Category", options: CATEGORIES.map((v) => ({ value: v, label: v })), value: current }],
    });
    if (!values?.category) return;
    await patch(ip, { category: values.category });
}

async function handleAddMember(groupId: string): Promise<void> {
    const devices = store.state.devices;
    const values = await formModal({
        title: "Add member to group",
        fields: [{ name: "ip", label: "Device IP", value: "", placeholder: devices[0]?.ip ?? "192.168.x.x" }],
    });
    if (!values?.ip) return;
    try {
        await store.request<unknown>(`/api/v1/groups/${encodeURIComponent(groupId)}/members`, { method: "POST", body: { ip: values.ip } });
        toast("Member added");
        await store.refreshDevices();
    } catch (error) { toast((error as Error).message, "error"); }
}

export default module;