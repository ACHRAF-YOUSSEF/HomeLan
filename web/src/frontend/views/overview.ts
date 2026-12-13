import { LayoutDashboard, Megaphone, Play, Plus, Square, Trash2 } from "lucide";
import type { AlertRecord, AnnouncementRecord } from "../../shared/types";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import { esc, fmtDateTime, iconSvg, timeAgo, toast } from "../ui";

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
            <h3>${iconSvg(Megaphone, "", 15)} Announcements</h3>
            <p class="card-sub">Notes posted to the dashboard — maintenance windows, policy changes, anything worth saying. Audience-filtered; nothing here is network telemetry.</p>
            ${announcementsCard(state)}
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

        // --- announcements (commit AA) -----------------------------------
        const annForm = root.querySelector<HTMLFormElement>('[data-act="ann-post-form"]');
        root.querySelector('[data-act="ann-post-toggle"]')?.addEventListener("click", () => {
            if (annForm) annForm.hidden = !annForm.hidden;
        });
        annForm?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const title = String(root.querySelector<HTMLInputElement>("#ann-title")?.value ?? "").trim();
            const body = String(root.querySelector<HTMLTextAreaElement>("#ann-body")?.value ?? "").trim();
            const expiresRaw = String(root.querySelector<HTMLInputElement>("#ann-expires")?.value ?? "");
            const checked = Array.from(root.querySelectorAll<HTMLInputElement>('input[name="ann-aud"]:checked')).map((i) => i.value);
            // "everyone" wins: a note for all roles needs no role list.
            const audience = checked.includes("all") ? ["all"] : checked;
            if (title === "" || body === "") { toast("Title and message are required", "error"); return; }
            if (audience.length === 0) { toast("Pick at least one audience", "error"); return; }
            let expiresAt: string | null = null;
            if (expiresRaw !== "") {
                const at = new Date(expiresRaw);
                if (Number.isNaN(at.getTime())) { toast("Expiry is not a valid date", "error"); return; }
                if (at.getTime() <= Date.now()) { toast("Expiry must be in the future", "error"); return; }
                expiresAt = at.toISOString();
            }
            try {
                await store.request<AnnouncementRecord>("/api/v1/announcements", { method: "POST", body: { title, body, audience, expiresAt } });
                if (annForm) annForm.hidden = true;
                toast("Announcement posted");
                await store.refreshAnnouncements();
            } catch (error) { toast((error as Error).message, "error", 8000); }
        });
        for (const button of root.querySelectorAll<HTMLButtonElement>('[data-act="ann-delete"]')) {
            button.addEventListener("click", async () => {
                const id = button.dataset.id ?? "";
                try {
                    await store.request(`/api/v1/announcements/${encodeURIComponent(id)}`, { method: "DELETE" });
                    toast("Announcement removed");
                    await store.refreshAnnouncements();
                } catch (error) { toast((error as Error).message, "error"); }
            });
        }
    },
};

function statCard(label: string, value: string, sub: string): string {
    return `<div class="card"><div class="stat"><span class="value">${esc(value)}</span><span class="unit">${esc(label)}</span></div><div class="card-sub" style="margin:6px 0 0">${esc(sub)}</div></div>`;
}

// ---------------------------------------------------------------------------
// Announcements (commit AA)
// ---------------------------------------------------------------------------

function isExpired(a: AnnouncementRecord): boolean {
    return a.expiresAt !== null && new Date(a.expiresAt).getTime() <= Date.now();
}

function announcementsCard(state: Parameters<typeof module.render>[0]): string {
    const isAdmin = state.role === "admin";
    const active = state.announcements.filter((a) => !isExpired(a));
    const expired = isAdmin ? state.announcements.filter(isExpired) : [];

    let body: string;
    if (active.length === 0 && expired.length === 0) {
        body = `<p class="dim" style="margin:0">No announcements right now.${isAdmin ? " Post one below if something is worth saying to everyone watching the dashboard." : ""}</p>`;
    } else {
        body = active.map((a) => announcementRow(a, isAdmin, false)).join("");
        if (expired.length > 0) {
            body += `<p class="dim" style="margin:10px 0 4px;font-size:12px">Expired (${expired.length}) — kept until an admin removes them:</p>${expired.map((a) => announcementRow(a, isAdmin, true)).join("")}`;
        }
    }

    // The composer is always in the DOM (hidden until asked for): a live
    // re-render then costs the form its open state but never its listeners,
    // and views in this codebase toggle locally instead of re-rendering.
    const composer = isAdmin
        ? `
        <div style="margin-top:10px">
            <button class="btn btn-sm btn-ghost" type="button" data-act="ann-post-toggle">${iconSvg(Plus, "", 12)} Post announcement</button>
            ${postForm()}
        </div>`
        : "";

    return `${body}${composer}`;
}

function announcementRow(a: AnnouncementRecord, isAdmin: boolean, expired: boolean): string {
    const audience = a.audience.includes("all") ? "everyone" : a.audience.map(esc).join(", ");
    const expires = a.expiresAt === null
        ? ""
        : ` · ${expired ? "expired" : `expires ${esc(fmtDateTime(a.expiresAt))}`}`;
    const remove = isAdmin
        ? `<button class="btn btn-sm btn-ghost" type="button" data-act="ann-delete" data-id="${esc(a.id)}" title="Remove this announcement">${iconSvg(Trash2, "", 12)}</button>`
        : "";
    return `
        <div style="border-top:1px solid var(--border);padding:10px 0;${expired ? "opacity:0.6;" : ""}">
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:baseline">
                <strong style="${expired ? "text-decoration:line-through" : ""}">${esc(a.title)}</strong>
                ${remove}
            </div>
            <p style="margin:4px 0 0;font-size:13px;white-space:pre-wrap">${esc(a.body)}</p>
            <p class="dim" style="margin:4px 0 0;font-size:11.5px">${esc(a.author)} · ${timeAgo(a.createdAt)} · audience: ${audience}${expires}</p>
        </div>`;
}

function postForm(): string {
    return `
        <form data-act="ann-post-form" hidden style="border-top:1px solid var(--border);margin-top:10px;padding-top:10px">
            <div class="field">
                <label for="ann-title">Title</label>
                <input id="ann-title" class="input" type="text" maxlength="200" required autocomplete="off" />
            </div>
            <div class="field">
                <label for="ann-body">Message</label>
                <textarea id="ann-body" class="input" rows="3" maxlength="4000" required></textarea>
            </div>
            <div class="field">
                <label for="ann-expires">Expires (optional)</label>
                <input id="ann-expires" class="input" type="datetime-local" />
            </div>
            <fieldset style="border:none;margin:0;padding:0">
                <legend class="dim" style="font-size:12px">Audience</legend>
                <label style="font-size:12.5px;margin-right:12px"><input type="checkbox" name="ann-aud" value="all" checked /> everyone</label>
                <label style="font-size:12.5px;margin-right:12px"><input type="checkbox" name="ann-aud" value="viewer" /> viewers</label>
                <label style="font-size:12.5px;margin-right:12px"><input type="checkbox" name="ann-aud" value="operator" /> operators</label>
                <label style="font-size:12.5px;margin-right:12px"><input type="checkbox" name="ann-aud" value="admin" /> admins</label>
            </fieldset>
            <div style="display:flex;gap:8px;margin-top:10px">
                <button class="btn btn-sm btn-primary" type="submit">${iconSvg(Megaphone, "", 12)} Post</button>
                <button class="btn btn-sm btn-ghost" type="button" data-act="ann-post-toggle">Cancel</button>
            </div>
        </form>`;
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