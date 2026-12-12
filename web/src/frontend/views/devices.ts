import { Ban, Laptop, Lock, PencilLine, Plus, Trash2, Unlock, Users } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DeviceEventKind, DeviceIdentityDetail, DeviceRecord } from "../../shared/types";
import { DEVICE_CATEGORIES } from "../../shared/types";
import { confirmModal, esc, formModal, iconSvg, timeAgo, toast } from "../ui";

let filter = "";
let lastDevicesHtml = "";

/**
 * The one honest wording for contested identity, reused verbatim in the
 * list badge, the banner, and the detail modal: a flag, never a verdict —
 * nothing merges, moves, or deletes because of it, and it never auto-clears.
 */
const AMBIGUITY_TITLE =
    "Identity contested: another row claims this MAC, or a MAC observation could not be attributed safely. " +
    "A flag, never a verdict — nothing has been merged, moved, or deleted, and it never auto-clears; an operator resolves it.";

/** Store events that can change a device record or its identity history. */
const LIVE_REFETCH_EVENTS = new Set(["scan", "devices", "inventory_changed", "resync", "control"]);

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

/**
 * One registry row. Shared by the full render and the filter-only refresh so
 * the two can never drift apart — both carry data-ip so a row click can open
 * the identity detail modal.
 */
function deviceRow(d: DeviceRecord, canControl: boolean): string {
    return `
        <tr class="clickable" data-ip="${esc(d.ip)}" title="Open identity detail">
            <td><span class="dot ${d.reachable ? "online" : d.internetAccess === "blocked" ? "blocked" : "offline"}"></span></td>
            <td class="mono">${esc(d.ip)}</td>
            <td>${d.name ? esc(d.name) : d.hostname ? esc(d.hostname) : `<span class="dim">—</span>`}${d.identityAmbiguous ? ` <span class="badge warn" title="${esc(AMBIGUITY_TITLE)}">contested</span>` : ""}</td>
            <td class="mono dim">${esc(d.mac ?? "—")}${d.macLocal ? ` <span class="badge" title="Locally administered address — the randomized/private-MAC hallmark (also set on VMs and some enterprise gear). A strong signal, never proof; identity resolution never merges on it alone.">randomized</span>` : ""}</td>
            <td>${d.vendor ? esc(d.vendor) + ` <span class="badge" title="heuristic OUI lookup">est.</span>` : `<span class="dim">—</span>`}</td>
            <td><span class="badge">${esc(d.category)}</span></td>
            <td>${d.trusted ? iconSvg(Lock, "", 13) + `<span class="badge ok">trusted</span>` : `<span class="dim">—</span>`}</td>
            <td>${internetBadge(d.internetAccess)}${d.blockReason ? `<div class="dim" style="font-size:11px">${esc(d.blockReason)}</div>` : ""}</td>
            <td class="dim">${timeAgo(d.lastSeen)}</td>
            ${rowActions(d, canControl)}
        </tr>`;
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
        const contested = state.devices.filter((d) => d.identityAmbiguous);

        lastDevicesHtml = devices.map((d) => deviceRow(d, canControl)).join("");

        return `
        ${contested.length > 0 ? `
        <div class="notice warn">
            <strong>${contested.length} device${contested.length === 1 ? "" : "s"} with contested identit${contested.length === 1 ? "y" : "ies"}.</strong>
            The same MAC is claimed by more than one row, or a MAC observation could not be attributed safely.
            Nothing has been merged, moved, or deleted — the flag waits for a human.
            <div class="mono dim" style="margin-top:4px">${contested.map((d) => esc(d.ip)).join(", ")}</div>
        </div>` : ""}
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
            if (!btn) {
                // A row click (not a button) opens the identity detail modal.
                const row = target?.closest<HTMLTableRowElement>("tr[data-ip]");
                if (row?.dataset.ip) void openDeviceDetail(row.dataset.ip);
                return;
            }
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
    tbody.innerHTML = devices.map((d) => deviceRow(d, canControl)).join("") || `<tr><td colspan="10" class="empty dim">no devices match — run a scan</td></tr>`;
}

// ---------------------------------------------------------------------------
// Identity detail modal (commit N): the dashboard's window into the identity
// model — permanent UUID, observation log, mutation history, ambiguity flag.
// ---------------------------------------------------------------------------

/** Only one identity modal at a time; opening a new one replaces the old. */
let closeActiveDetail: (() => void) | null = null;

function eventBadgeClass(kind: DeviceEventKind): string {
    if (kind === "ambiguity_detected") return "warn";
    if (kind === "ambiguity_cleared") return "ok";
    return "accent";
}

function renderIdentityDetail(body: HTMLElement, editBtn: HTMLButtonElement, d: DeviceIdentityDetail): void {
    const rec = d.device;
    const label = rec.name ?? rec.hostname ?? rec.ip;
    const subBits = [
        `<span class="mono">${esc(rec.ip)}</span>`,
        rec.hostname && rec.hostname !== label ? esc(rec.hostname) : "",
        esc(rec.category),
        rec.trusted ? "trusted" : "",
        `internet: ${esc(rec.internetAccess)}`,
    ].filter(Boolean);

    body.innerHTML = `
        <h3 style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:2px">
            <span class="dot ${rec.reachable ? "online" : rec.internetAccess === "blocked" ? "blocked" : "offline"}"></span>
            ${esc(label)}
            ${rec.identityAmbiguous ? `<span class="badge warn" title="${esc(AMBIGUITY_TITLE)}">contested</span>` : ""}
        </h3>
        <p class="dim" style="margin:0 0 4px">${subBits.join(" · ")}</p>
        ${rec.identityAmbiguous ? `
        <div class="notice warn" style="margin:12px 0 4px">
            <strong>Identity contested.</strong>
            Another row claims this MAC, or a MAC observation could not be attributed safely.
            This is a flag, never a verdict — nothing has been merged, moved, or deleted, and it
            never auto-clears; an operator resolves it.
        </div>` : ""}

        <h4>Permanent identity</h4>
        ${d.deviceId
            ? `<p class="mono" style="word-break:break-all;font-size:12.5px" title="UUID — never changes. IP, MAC, and hostname are observations of it; a DHCP move re-points the row, the UUID stays.">${esc(d.deviceId)}</p>`
            : `<p class="dim">No durable identity backing (in-memory store) — no UUID, no observation log, no history.</p>`}

        <h4>Observations</h4>
        ${d.identities.length === 0
            ? `<p class="dim">No observations recorded yet.</p>`
            : `<table class="data"><thead><tr><th>Kind</th><th>Value</th><th>First seen</th><th>Last seen</th><th>Source</th></tr></thead><tbody>
                ${d.identities.map((o) => `<tr>
                    <td><span class="badge">${esc(o.kind)}</span></td>
                    <td class="mono">${esc(o.value)}</td>
                    <td class="dim">${o.firstSeenAt ? timeAgo(o.firstSeenAt) : "never"}</td>
                    <td class="dim">${o.lastSeenAt ? timeAgo(o.lastSeenAt) : "never"}</td>
                    <td><span class="badge ${o.observationSource === "router" ? "accent" : o.observationSource === "manual" ? "ok" : ""}">${esc(o.observationSource)}</span></td>
                </tr>`).join("")}
            </tbody></table>`}

        <h4>Identity history</h4>
        ${d.events.length === 0
            ? `<p class="dim">No identity mutations recorded.</p>`
            : `<ul class="event-list">
                ${d.events.map((e) => `<li>
                    <span class="badge ${eventBadgeClass(e.kind)}">${esc(e.kind.replaceAll("_", " "))}</span>
                    <span class="dim">${timeAgo(e.at)}</span>
                    <details><summary>evidence</summary><pre>${esc(JSON.stringify(e.evidence, null, 2))}</pre></details>
                </li>`).join("")}
            </ul>`}

        ${rec.openPorts && rec.openPorts.length > 0 ? `<h4>Open ports</h4><p class="mono">${rec.openPorts.join(", ")}</p>` : ""}
        <p class="dim" style="margin-top:14px;font-size:12px">
            first seen ${rec.firstSeen ? timeAgo(rec.firstSeen) : "never"} · last seen ${rec.lastSeen ? timeAgo(rec.lastSeen) : "never"}${rec.lastScanSubnet ? ` · last sweep ${esc(rec.lastScanSubnet)}` : ""}
        </p>`;
    editBtn.disabled = false;
}

async function openDeviceDetail(ip: string): Promise<void> {
    closeActiveDetail?.(); // one modal at a time

    const overlay = document.createElement("div");
    overlay.className = "modal-overlay";
    overlay.innerHTML = `
        <div class="modal modal-wide" role="dialog" aria-modal="true" aria-label="Device identity ${esc(ip)}">
            <div data-detail-body><p class="dim"><span class="spinner"></span> loading identity…</p></div>
            <div class="modal-actions">
                <button class="btn" data-act="dev-detail-edit" disabled>${iconSvg(PencilLine, "", 13)} Edit</button>
                <button class="btn btn-primary" data-act="dev-detail-close">Close</button>
            </div>
        </div>`;
    document.body.append(overlay);

    const body = overlay.querySelector<HTMLElement>("[data-detail-body]")!;
    const editBtn = overlay.querySelector<HTMLButtonElement>('[data-act="dev-detail-edit"]')!;
    let current: DeviceIdentityDetail | null = null;
    let closed = false;

    const close = (): void => {
        closed = true;
        closeActiveDetail = null;
        unsubscribe();
        document.removeEventListener("keydown", onKey);
        window.removeEventListener("hashchange", onHash);
        overlay.remove();
    };
    const onKey = (event: KeyboardEvent): void => { if (event.key === "Escape") close(); };
    const onHash = (): void => close(); // navigating away dismisses the modal
    closeActiveDetail = close;

    const load = async (): Promise<void> => {
        try {
            const detail = await store.request<DeviceIdentityDetail>(`/api/v1/devices/${encodeURIComponent(ip)}/identity`);
            if (closed) return;
            current = detail;
            renderIdentityDetail(body, editBtn, detail);
        } catch (error) {
            if (closed) return;
            body.innerHTML = `<p class="dim">Could not load device identity: ${esc((error as Error).message)}</p>`;
        }
    };

    // Live updates: while the modal is open, re-fetch on store events that
    // can change the record or its history. Audit-only notifications are
    // skipped so the modal never re-renders under the operator's cursor for
    // unrelated activity.
    const unsubscribe = store.subscribe((event) => {
        if (closed) return;
        if (event && !LIVE_REFETCH_EVENTS.has(event.type)) return;
        void load();
    });

    overlay.addEventListener("click", (event) => {
        const target = event.target as HTMLElement;
        if (target === overlay || target.dataset.act === "dev-detail-close") close();
        else if (target.dataset.act === "dev-detail-edit" && current) {
            close();
            void handleEdit(ip);
        }
    });
    document.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", onHash);

    await load();
}

async function handleEdit(ip: string): Promise<void> {
    const device = store.state.devices.find((d) => d.ip === ip);
    if (!device) return;
    const values = await formModal({
        title: `Edit ${ip}`,
        confirmLabel: "Save",
        fields: [
            { name: "name", label: "Display name (empty clears)", value: device.name ?? "", placeholder: device.hostname ?? "" },
            { name: "category", label: "Category", type: "text", options: DEVICE_CATEGORIES.map((v) => ({ value: v, label: v })), value: device.category },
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