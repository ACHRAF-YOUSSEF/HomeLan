import { Activity, Clock, Pause, Play, Square } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import { esc, fmtDateTime, iconSvg, timeAgo, toast } from "../ui";

const module: ViewModule = {
    id: "monitoring",
    title: "Monitoring",
    subtitle: "Drive the discovery loop and queue timed control actions. Errors surface here instead of failing silently.",
    icon: Activity,
    render(state) {
        const watch = state.watch;
        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(watch?.phase === "running" ? Play : Square, "", 15)} Discovery loop</h3>
                <p class="card-sub">Cycles never overlap; a wedged scan process is killed by the safety deadline.</p>
                ${watchRow(state)}
                <form class="row" style="margin-top:10px">
                    <div class="field" style="flex:1;min-width:150px;margin:0">
                        <label for="w-subnet">Subnet</label>
                        <input id="w-subnet" name="subnet" class="input mono" placeholder="${esc(watch?.subnet ?? "e.g. 192.168.1.0/24")}" />
                    </div>
                    <div class="field" style="width:90px;margin:0">
                        <label for="w-interval">Every (s)</label>
                        <input id="w-interval" name="intervalSeconds" class="input" type="number" min="0.5" max="3600" step="0.5" value="${esc(String(watch?.intervalSeconds ?? 30))}" />
                    </div>
                    <div class="field" style="width:90px;margin:0">
                        <label for="w-timeout">Timeout</label>
                        <input id="w-timeout" name="timeout" class="input" type="number" min="0.05" max="60" step="0.05" value="${esc(String(watch?.timeoutSeconds ?? 1))}" />
                    </div>
                </form>
                <div style="display:flex;gap:8px;margin-top:6px;flex-wrap:wrap">
                    ${watch?.phase === "running"
                        ? `<button class="btn btn-sm" data-act="w-pause">${iconSvg(Pause, "", 13)} Pause</button>`
                        : watch?.phase === "paused"
                        ? `<button class="btn btn-sm" data-act="w-resume">${iconSvg(Play, "", 13)} Resume</button>`
                        : ""}
                    <button class="btn btn-sm btn-primary" data-act="w-start">${iconSvg(Play, "", 13)} Start</button>
                    <button class="btn btn-sm btn-ghost" data-act="w-stop">${iconSvg(Square, "", 13)} Stop</button>
                </div>
            </div>

            <div class="card">
                <h3>${iconSvg(Clock, "", 15)} Last sweep deltas</h3>
                <p class="card-sub">Pushed live over SSE whenever a scan completes.</p>
                ${lastScanCard(state)}
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>Scheduled actions</h3>
            <p class="card-sub">One-shot block/unblock entries; they survive restarts and execute through the router provider.</p>
            ${scheduleTable(state)}
        </div>`;
    },

    bind(root) {
        const act = async (name: "start" | "pause" | "resume" | "stop"): Promise<void> => {
            if (name === "start") {
                const subnet = String(root.querySelector<HTMLInputElement>("#w-subnet")?.value ?? "").trim();
                const intervalSeconds = Number(root.querySelector<HTMLInputElement>("#w-interval")?.value);
                const timeout = Number(root.querySelector<HTMLInputElement>("#w-timeout")?.value);
                if (!subnet && !store.state.watch?.subnet) { toast("enter a subnet to start", "error"); return; }
                try {
                    await store.request<unknown>("/api/v1/watch/start", { method: "POST", body: { ...(subnet ? { subnet } : {}), intervalSeconds, timeout } });
                    toast("Watch started");
                } catch (error) { toast((error as Error).message, "error"); return; }
            } else {
                try { await store.request<unknown>(`/api/v1/watch/${name}`, { method: "POST" }); }
                catch (error) { toast((error as Error).message, "error"); return; }
            }
            void store.refreshDevices();
        };

        root.querySelector('[data-act="w-start"]')?.addEventListener("click", () => void act("start"));
        root.querySelector('[data-act="w-pause"]')?.addEventListener("click", () => void act("pause"));
        root.querySelector('[data-act="w-resume"]')?.addEventListener("click", () => void act("resume"));
        root.querySelector('[data-act="w-stop"]')?.addEventListener("click", () => void act("stop"));

        root.addEventListener("click", (event) => {
            const btn = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-act='sched-cancel']");
            if (!btn) return;
            void store.request<unknown>(`/api/v1/schedules/${encodeURIComponent(btn.dataset.id ?? "")}`, { method: "DELETE" })
                .then(() => { toast("Schedule cancelled"); void store.refreshDevices(); })
                .catch((e) => toast((e as Error).message, "error"));
        });

        root.querySelector<HTMLFormElement>('[data-act="sched-create"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const form = new FormData(event.target as HTMLFormElement);
            const local = String(form.get("at") ?? "");
            const atMs = Date.parse(local);
            if (Number.isNaN(atMs)) { toast("invalid date/time", "error"); return; }
            try {
                await store.request<unknown>("/api/v1/schedules", {
                    method: "POST",
                    body: { ip: String(form.get("ip")), action: String(form.get("action")), at: new Date(atMs).toISOString() },
                });
                toast("Scheduled");
                void store.refreshDevices();
            } catch (error) { toast((error as Error).message, "error", 6000); }
        });
    },
};

function watchRow(state: Parameters<typeof module.render>[0]): string {
    const watch = state.watch;
    if (!watch) return `<p class="dim">status unavailable</p>`;
    const badge =
        watch.phase === "running" ? `<span class="badge online">running</span>`
        : watch.phase === "paused" ? `<span class="badge warn">paused</span>`
        : `<span class="badge">stopped</span>`;
    return `
        <p>${badge} ${watch.subnet ? `<span class="mono dim">${esc(watch.subnet)}</span>` : ""}</p>
        <p class="card-sub">last scan ${esc(timeAgo(watch.lastScanAt))}${watch.lastError ? ` · error: <span style="color:var(--err)">${esc(watch.lastError)}</span>` : ""}</p>`;
}

function countdown(atMs: number): string {
    const ms = atMs - Date.now();
    if (ms <= 0) return "due now";
    const s = Math.floor(ms / 1000);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m`;
    return `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}m`;
}

function lastScanCard(state: Parameters<typeof module.render>[0]): string {
    const report = state.lastScanReport;
    if (!report) return `<p class="dim">No scan completed yet in this session.</p>`;
    return `
        <p>${esc(report.subnet)} · ${esc(fmtDateTime(report.scannedAt))}</p>
        <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
            <span class="badge ok">+${report.added.length} added</span>
            <span class="badge accent">${report.newlyReachable.length} reachable</span>
            ${report.wentOffline.length > 0 ? `<span class="badge warn">${report.wentOffline.length} offline</span>` : ""}
        </div>
        ${report.changedFields.length > 0 ? `<p class="card-sub" style="margin-top:8px">field changes: <span class="mono">${esc(report.changedFields.slice(0, 6).join(" "))}${report.changedFields.length > 6 ? " …" : ""}</span></p>` : ""}`;
}

function scheduleTable(state: Parameters<typeof module.render>[0]): string {
    const rows = state.schedules.map((s) => `
        <tr>
            <td class="mono">${esc(s.ip)}</td>
            <td>${s.action === "block" ? `<span class="badge blocked">block</span>` : `<span class="badge ok">unblock</span>`}</td>
            <td>${esc(fmtDateTime(new Date(s.atMs).toISOString()))} <span class="dim">in ${countdown(s.atMs)}</span></td>
            <td><button class="btn btn-sm btn-ghost" data-act="sched-cancel" data-id="${esc(s.id)}">cancel</button></td>
        </tr>`).join("");

    return `
        ${state.schedules.length > 0 ? `<div class="table-wrap"><table class="data"><thead><tr><th>Device</th><th>Action</th><th>Fires at</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="dim">No scheduled actions.</p>`}
        <form class="row" data-act="sched-create" style="margin-top:12px;align-items:end">
            <div class="field" style="min-width:140px;margin:0">
                <label for="s-ip">Device IP</label>
                <input id="s-ip" name="ip" class="input mono" list="dev-ips" placeholder="192.168.x.x" required />
                <datalist id="dev-ips">${state.devices.map((d) => `<option value="${esc(d.ip)}">${esc(d.name ?? d.hostname ?? "")}</option>`).join("")}</datalist>
            </div>
            <div class="field" style="margin:0">
                <label for="s-action">Action</label>
                <select id="s-action" name="action" class="input"><option value="block">block internet</option><option value="unblock">unblock</option></select>
            </div>
            <div class="field" style="margin:0">
                <label for="s-at">When</label>
                <input id="s-at" name="at" class="input" type="datetime-local" required />
            </div>
            <button class="btn btn-sm" type="submit">Schedule</button>
        </form>`;
}

export default module;