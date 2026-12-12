import { Activity, Router, Settings } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DiagnosticCheck, DiagnosticStatus, RouterClientInfo, RouterDiagnosticsReport, RouterStatus } from "../../shared/types";
import { confirmModal, esc, fmtDateTime, iconSvg, toast } from "../ui";

/** Credential-free config view as returned by GET /api/v1/router. */
interface CfgView {
    provider: string;
    baseUrl: string;
    username: string;
    enableFirewallControl?: boolean;
    hasPassword?: boolean;
}

function cfgOf(router: RouterStatus): CfgView | null {
    return ((router as RouterStatus & { config?: unknown }).config ?? null) as CfgView | null;
}

// Last diagnostics report / client list, kept outside render() so live SSE
// re-renders (which rebuild .view from state) do not wipe the results.
let lastReport: RouterDiagnosticsReport | null = null;
let lastClients: RouterClientInfo[] | null = null;
let lastClientsError: string | null = null;

const module: ViewModule = {
    id: "router",
    title: "Router Settings",
    subtitle: "Connect a management interface. PortWatch detects real capabilities and refuses to simulate anything unsupported.",
    icon: Router,
    render(state) {
        const router = state.router;
        if (!router) return `<p class="dim">loading…</p>`;

        const cfg = cfgOf(router);

        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(Settings, "", 15)} Connection</h3>
                ${statusRow(router)}
                <form data-act="router-form" style="margin-top:10px">
                    <div class="field">
                        <label for="r-provider">Provider</label>
                        <select id="r-provider" name="provider" class="input">
                            <option value="openwrt" ${cfg?.provider === "openwrt" ? "selected" : ""}>OpenWrt (ubus JSON-RPC)</option>
                            <option value="tplink" ${cfg?.provider === "tplink" ? "selected" : ""}>TP-Link Archer (encrypted management interface)</option>
                        </select>
                    </div>
                    <div class="field">
                        <label for="r-url">Base URL</label>
                        <input id="r-url" name="baseUrl" class="input mono" value="${esc(cfg?.baseUrl ?? "")}" placeholder="http://192.168.1.1" required />
                    </div>
                    <div class="field">
                        <label for="r-user">Username</label>
                        <input id="r-user" name="username" class="input mono" value="${esc(cfg?.username ?? "")}" placeholder="root" required autocomplete="off" />
                    </div>
                    <div class="field">
                        <label for="r-pass">Password ${cfg?.hasPassword ? `<span class="dim">(stored — leave blank to keep)</span>` : ""}</label>
                        <input id="r-pass" name="password" type="password" class="input" autocomplete="new-password" placeholder="${cfg?.hasPassword ? "••••••••" : "leave blank to authenticate later"}" />
                    </div>
                    <div class="field">
                        <label><input type="checkbox" name="enableFirewallControl" ${cfg?.enableFirewallControl ? "checked" : ""} /> Enable firewall-rule control</label>
                        <span class="dim" style="font-size:12px">Opt-in. This writes firewall rules on the router — only enable if you accept that risk. Required for block/unblock.</span>
                    </div>
                    <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
                        <button class="btn btn-primary btn-sm" type="submit">${iconSvg(Router, "", 13)} Save & connect</button>
                        <button class="btn btn-sm" type="button" data-act="router-test">Test connection</button>
                        ${cfg ? `<button class="btn btn-sm btn-danger" type="button" data-act="router-clear">Remove config</button>` : ""}
                    </div>
                </form>
            </div>

            <div class="card">
                <h3>${iconSvg(Activity, "", 15)} Verification diagnostics</h3>
                <p class="card-sub">Ordered, read-only verification of this router's management interface. Every capability is reported as <strong>verified</strong> (proven on this device), <strong>needs testing</strong> (endpoint exists, shape unconfirmed), or <strong>unsupported</strong> — nothing is ever simulated. Destructive write paths are never probed.</p>
                <div class="field" style="margin-top:8px">
                    <label for="r-diag-pass">Password for this run only ${cfg?.hasPassword ? `<span class="dim">(optional — use stored one if blank)</span>` : ""}</label>
                    <input id="r-diag-pass" type="password" class="input" autocomplete="off" placeholder="${cfg?.hasPassword ? "blank = stored password" : "blank = pre-auth probes only"}" />
                    <span class="dim" style="font-size:12px">Used in memory for this run only — never stored, echoed, or written to the audit log.</span>
                </div>
                <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
                    <button class="btn btn-sm" type="button" data-act="router-diag">${iconSvg(Activity, "", 12)} Run diagnostics</button>
                </div>
                <div id="diag-box" style="margin-top:10px">${lastReport ? diagnosticsReport(lastReport) : ""}</div>
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>Detection results</h3>
            ${capabilityBlock(router)}
            <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
            <h3 style="font-size:14px">Clients seen by the router</h3>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
                ${router.capabilities?.clients ? `<button class="btn btn-sm" data-act="router-clients">${iconSvg(Router, "", 12)} Load clients</button>` : ""}
                ${router.configured ? `<button class="btn btn-sm" data-act="router-sync">${iconSvg(Activity, "", 12)} Sync into device store</button>` : ""}
            </div>
            <span class="dim" style="font-size:12px;margin-left:8px">Sync merges router observations additively — it never marks devices offline.</span>
            <div id="clients-box" style="margin-top:10px">${lastClients ? clientsTable(lastClients) : lastClientsError ? `<div class="notice err">${esc(lastClientsError)}</div>` : clientsPlaceholder(router)}</div>
        </div>`;
    },

    bind(root) {
        root.querySelector<HTMLFormElement>('[data-act="router-form"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const form = new FormData(event.target as HTMLFormElement);
            const body: Record<string, unknown> = {
                provider: String(form.get("provider")),
                baseUrl: String(form.get("baseUrl")),
                username: String(form.get("username")),
                enableFirewallControl: form.get("enableFirewallControl") === "on",
            };
            const password = String(form.get("password") ?? "");
            if (password) body.password = password;

            try {
                await store.request<RouterStatus>("/api/v1/router", { method: "PUT", body });
                toast("Configuration saved — connecting…");
                // Pull the new status immediately; the SSE broadcast confirms
                // the outcome once the router login finishes.
                void store.refreshRouter();
            } catch (error) { toast((error as Error).message, "error", 6000); }
        });

        root.querySelector('[data-act="router-test"]')?.addEventListener("click", async () => {
            try {
                const result = await store.request<{ ok: boolean; status: RouterStatus }>("/api/v1/router/test", { method: "POST" });
                if (result.ok) toast("Connected — capabilities detected", "success");
                else toast(`Connection failed: ${result.status.message ?? "unknown reason"}`, "error", 6000);
            } catch (error) { toast((error as Error).message, "error"); }
        });

        root.querySelector('[data-act="router-clear"]')?.addEventListener("click", () => void handleClear());

        root.querySelector('[data-act="router-clients"]')?.addEventListener("click", () => void loadClients(root));

        root.querySelector('[data-act="router-diag"]')?.addEventListener("click", () => void runDiagnostics(root));

        root.querySelector('[data-act="router-sync"]')?.addEventListener("click", () => void syncRouterClients(root));
    },
};

async function handleClear(): Promise<void> {
    const ok = await confirmModal({
        title: "Remove router configuration?",
        danger: true,
        confirmLabel: "Remove",
        body: "<p>The stored credentials on disk will be deleted and the router becomes unconfigured. Block/unblock stays unavailable until you connect one again.</p>",
    });
    if (!ok) return;
    try {
        await store.request<RouterStatus>("/api/v1/router", { method: "DELETE" });
        lastReport = null; // results belonged to the removed configuration
        lastClients = null;
        lastClientsError = null;
        toast("Router configuration removed");
    } catch (error) { toast((error as Error).message, "error"); }
}

async function loadClients(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#clients-box");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span>`;
    try {
        const { clients } = await store.request<{ clients: RouterClientInfo[] }>("/api/v1/router/clients");
        lastClients = clients;
        lastClientsError = null;
        box.innerHTML = clientsTable(clients);
    } catch (error) {
        lastClients = null;
        lastClientsError = (error as Error).message;
        box.innerHTML = `<div class="notice err">${esc(lastClientsError)}</div>`;
    }
}

async function runDiagnostics(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#diag-box");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span> Running ordered verification probes…`;

    const passInput = root.querySelector<HTMLInputElement>("#r-diag-pass");
    const password = passInput?.value ?? "";
    if (passInput) passInput.value = ""; // never keep the typed password in the DOM

    try {
        const report = await store.request<RouterDiagnosticsReport>("/api/v1/router/diagnostics", { method: "POST", body: password ? { password } : {} });
        lastReport = report; // survives live re-renders until the next run
        box.innerHTML = diagnosticsReport(report);
        toast(`Diagnostics complete: ${report.summary.verified} verified, ${report.summary.needsTesting} needs testing, ${report.summary.unsupported} unsupported${report.summary.errors ? `, ${report.summary.errors} errors` : ""}`, report.summary.errors > 0 ? "error" : "success", 8000);
    } catch (error) {
        lastReport = null;
        box.innerHTML = `<div class="notice err">${esc((error as Error).message)}</div>`;
    }
}

async function syncRouterClients(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#clients-box");
    if (box) box.innerHTML = `<span class="spinner"></span>`;
    try {
        const result = await store.request<{ added: number; enriched: number; clients: RouterClientInfo[] }>("/api/v1/router/sync-clients", { method: "POST" });
        lastClients = result.clients;
        lastClientsError = null;
        if (box) box.innerHTML = clientsTable(result.clients);
        toast(`Router sync: ${result.added} device(s) added, ${result.enriched} enriched`, "success");
        // The merged devices now live in the store — refresh other views too.
        void store.refreshDevices();
    } catch (error) {
        lastClients = null;
        lastClientsError = (error as Error).message;
        if (box) box.innerHTML = `<div class="notice err">${esc(lastClientsError)}</div>`;
        toast((error as Error).message, "error", 6000);
    }
}

function statusBadge(status: DiagnosticStatus): string {
    const labels: Record<DiagnosticStatus, string> = { verified: "verified", needs_testing: "needs testing", unsupported: "unsupported", error: "error" };
    const cls: Record<DiagnosticStatus, string> = { verified: "ok", needs_testing: "warn", unsupported: "", error: "err" };
    return `<span class="badge ${cls[status]}">${labels[status]}</span>`;
}

function diagnosticsReport(report: RouterDiagnosticsReport): string {
    const summary = `<p style="font-size:12.5px;margin:0 0 10px">
        ${statusBadge("verified")} <span class="mono dim">${report.summary.verified}</span>&nbsp;
        ${statusBadge("needs_testing")} <span class="mono dim">${report.summary.needsTesting}</span>&nbsp;
        ${statusBadge("unsupported")} <span class="mono dim">${report.summary.unsupported}</span>&nbsp;
        ${statusBadge("error")} <span class="mono dim">${report.summary.errors}</span>
        &nbsp;<span class="dim">run ${esc(fmtDateTime(report.generatedAt))} · ${esc(report.providerId)} @ ${esc(report.baseUrl)}</span>
    </p>`;

    const rows = report.checks.map((check: DiagnosticCheck) => `
        <tr>
            <td>${esc(check.label)}${check.requiresAuth ? ` <span class="dim" title="required an authenticated session">(auth)</span>` : ""}</td>
            <td>${statusBadge(check.status)}</td>
            <td class="dim" style="font-size:12px">${esc(check.detail ?? "")}${typeof check.httpStatus === "number" ? ` <span class="mono">(HTTP ${check.httpStatus})</span>` : ""}</td>
        </tr>`).join("");

    const table = report.checks.length > 0
        ? `<div class="table-wrap"><table class="data"><thead><tr><th>Check</th><th>Status</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table></div>`
        : `<p class="dim">No checks ran.</p>`;

    const notes = report.notes ?? [];
    const notesBlock = notes.length > 0
        ? `<div style="margin-top:10px">${notes.map((n) => `<p class="card-sub" style="margin:4px 0">• ${esc(n)}</p>`).join("")}</div>`
        : "";

    return summary + table + notesBlock;
}

function statusRow(router: RouterStatus): string {
    const badge = !router.configured ? `<span class="badge">not configured</span>`
        : router.reachable ? `<span class="badge ok">connected</span>`
        : `<span class="badge warn">configured, unreachable</span>`;
    return `<p>${badge} ${router.providerId ? `<span class="mono dim">${esc(router.providerId)}</span>` : ""}</p>
        ${router.message ? `<p style="color:var(--err);font-size:12.5px">${esc(router.message)}</p>` : ""}
        <p class="card-sub">last check: ${esc(fmtDateTime(router.lastCheckedAt))}</p>`;
}

function capabilityBlock(router: RouterStatus): string {
    const caps = router.capabilities;
    if (!caps) return `<p class="dim">No detection run yet. Save the configuration or press <strong>Test connection</strong> — PortWatch probes for real features and records what exists.</p>`;
    const rows: Array<[string, boolean]> = [
        ["Client discovery", caps.clients],
        ["Traffic statistics", caps.trafficStats],
        ["Internet-access control", caps.internetControl],
        ["Bandwidth limiting", caps.bandwidthLimit],
    ];
    return `<div class="table-wrap"><table class="data"><tbody>
        ${rows.map(([label, ok]) => `<tr><td>${esc(label)}</td><td>${ok ? `<span class="badge ok">supported</span>` : `<span class="badge">unavailable</span>`}</td></tr>`).join("")}
    </tbody></table></div>
    ${!caps.internetControl ? `<p class="card-sub" style="margin-top:8px">Without internet-access control, block/unblock stays honestly unavailable on this router.</p>` : ""}`;
}

function clientsPlaceholder(router: RouterStatus): string {
    if (!router.configured) return `<p class="dim">Configure a router first.</p>`;
    if (!router.capabilities?.clients) return `<p class="dim">The connected router does not expose a client list.</p>`;
    return `<p class="dim">Press “Load clients” to query the router.</p>`;
}

function clientsTable(clients: RouterClientInfo[]): string {
    if (clients.length === 0) return `<p class="dim">The router reported zero clients.</p>`;
    return `<div class="table-wrap"><table class="data"><thead><tr><th>IP</th><th>MAC</th><th>Name</th><th>Online</th></tr></thead><tbody>
        ${clients.map((c) => `<tr>
            <td class="mono">${esc(c.ip ?? "—")}</td>
            <td class="mono dim">${esc(c.mac ?? "—")}</td>
            <td>${esc(c.name ?? "—")}</td>
            <td>${c.online === null ? `<span class="dim">?</span>` : c.online ? `<span class="badge ok">yes</span>` : `<span class="badge warn">no</span>`}</td>
        </tr>`).join("")}
    </tbody></table></div>`;
}

export default module;
