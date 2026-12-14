import { Activity, Globe, Play, Search, Users } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DnsPolicyListState } from "../store";
import type { DeviceRecord, DnsCoverageEntry, DnsQueryEntry, DnsStatus } from "../../shared/types";
import { confirmModal, esc, fmtDateTime, iconSvg, toast } from "../ui";
import { DNS_LIMITS_HTML, syncPoliciesNow, syncStateBadge } from "./dns-shared";

/**
 * DNS instance view (commit R): connection + config, detected capabilities,
 * enforcement status with the verbatim limitations wording, manual sync, and
 * the instance's own query log (read-only mirror browser).
 */

// Query-log browsing state lives outside render() so live re-renders (which
// rebuild .view from store state) never wipe a loaded page.
interface QueryLogPage {
    entries: DnsQueryEntry[];
    /** Cursor for the next older page: the oldest entry's timestamp. */
    olderThan: string | null;
    error: string | null;
    loading: boolean;
    /** True when a page came back shorter than requested — nothing older. */
    exhausted: boolean;
}
let queryLog: QueryLogPage | null = null;
let qlSearch = "";
let qlReason = "";

/**
 * Loaded coverage page (commit S, audit §16.6): same module-state reason as
 * the query log — live re-renders must not wipe a loaded page.
 */
interface CoverageState {
    entries: DnsCoverageEntry[];
    windowHours: number;
    retentionDays: number;
    error: string | null;
    loading: boolean;
}
let coverage: CoverageState | null = null;

const COVERAGE_WINDOWS: Array<[number, string]> = [
    [1, "Last hour"],
    [24, "Last 24 hours"],
    [168, "Last 7 days"],
    [720, "Last 30 days"],
];

const PAGE_SIZE = 100;

/** Mirrors the server's blocked-reason rule (Filtered* or Denied). */
function isBlockedReason(reason: string): boolean {
    return reason.startsWith("Filtered") || reason === "Denied";
}

function cfgOf(dns: DnsStatus): { provider: string; baseUrl: string; username: string; enableWriteControl: boolean; hasPassword: boolean } | null {
    return dns.config ?? null;
}

const module: ViewModule = {
    id: "dns",
    title: "DNS",
    subtitle: "Connect a DNS instance, see what it actually does, and keep the verbatim bypass limitations in view.",
    icon: Globe,

    render(state) {
        const dns = state.dns;
        if (!dns) return `<p class="dim">loading…</p>`;
        const cfg = cfgOf(dns);
        const policies = state.dnsPolicies;

        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(Globe, "", 15)} Connection</h3>
                ${statusRow(dns)}
                <form data-act="dns-form" style="margin-top:10px">
                    <div class="field">
                        <label for="d-provider">Provider</label>
                        <select id="d-provider" name="provider" class="input">
                            <option value="adguard" ${cfg?.provider === "adguard" ? "selected" : ""}>AdGuard Home</option>
                        </select>
                    </div>
                    <div class="field">
                        <label for="d-url">Base URL</label>
                        <input id="d-url" name="baseUrl" class="input mono" value="${esc(cfg?.baseUrl ?? "")}" placeholder="http://192.168.1.2:3000" required />
                    </div>
                    <div class="field">
                        <label for="d-user">Username</label>
                        <input id="d-user" name="username" class="input mono" value="${esc(cfg?.username ?? "")}" placeholder="admin" required autocomplete="off" />
                    </div>
                    <div class="field">
                        <label for="d-pass">Password ${cfg?.hasPassword ? `<span class="dim">(stored — leave blank to keep)</span>` : ""}</label>
                        <input id="d-pass" name="password" type="password" class="input" autocomplete="new-password" placeholder="${cfg?.hasPassword ? "••••••••" : "leave blank to authenticate later"}" />
                    </div>
                    <div class="field">
                        <label><input type="checkbox" name="enableWriteControl" ${cfg?.enableWriteControl ? "checked" : ""} /> Enable write control (policy enforcement)</label>
                        <span class="dim" style="font-size:12px">Opt-in. When enabled, Homelan writes DNS rules and clients to this instance to enforce policies. When disabled, Homelan only reads — policy sync reports "skipped" until you enable this.</span>
                    </div>
                    <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
                        <button class="btn btn-primary btn-sm" type="submit">${iconSvg(Globe, "", 13)} Save & connect</button>
                        <button class="btn btn-sm" type="button" data-act="dns-test">Test connection</button>
                        ${cfg ? `<button class="btn btn-sm btn-danger" type="button" data-act="dns-clear">Remove config</button>` : ""}
                    </div>
                </form>
            </div>

            <div class="card">
                <h3>${iconSvg(Play, "", 15)} Enforcement & sync</h3>
                ${enforcementBlock(dns, policies)}
                <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
                <h3 style="font-size:14px">What these restrictions can and cannot do</h3>
                ${DNS_LIMITS_HTML}
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Activity, "", 15)} Detected capabilities</h3>
            ${capabilityBlock(dns)}
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Users, "", 15)} Client coverage</h3>
            ${coverageBlock()}
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Search, "", 15)} Query log</h3>
            <p class="card-sub">The DNS instance's own log, mirrored read-only. It shows queries the instance actually saw — devices that bypass it (DoH, VPN, hardcoded resolvers) never appear here, and that absence is honest evidence of the bypass, not of health.</p>
            ${queryLogBlock(dns)}
        </div>`;
    },

    bind(root) {
        root.querySelector<HTMLFormElement>('[data-act="dns-form"]')?.addEventListener("submit", async (event) => {
            event.preventDefault();
            const form = new FormData(event.target as HTMLFormElement);
            const body: Record<string, unknown> = {
                provider: String(form.get("provider")),
                baseUrl: String(form.get("baseUrl")),
                username: String(form.get("username")),
                enableWriteControl: form.get("enableWriteControl") === "on",
            };
            const password = String(form.get("password") ?? "");
            if (password) body.password = password;

            try {
                await store.request<unknown>("/api/v1/dns", { method: "PUT", body });
                toast("DNS configuration saved — connecting…");
                void store.refreshDns();
            } catch (error) { toast((error as Error).message, "error", 6000); }
        });

        root.querySelector('[data-act="dns-test"]')?.addEventListener("click", async () => {
            try {
                const result = await store.request<{ ok: boolean; status: DnsStatus }>("/api/v1/dns/test", { method: "POST" });
                if (result.ok) toast("Connected — capabilities detected", "success");
                else toast(`Connection failed: ${result.status.message ?? "unknown reason"}`, "error", 6000);
                void store.refreshDns();
            } catch (error) { toast((error as Error).message, "error"); }
        });

        root.querySelector('[data-act="dns-clear"]')?.addEventListener("click", () => void handleClear());
        root.querySelector('[data-act="dns-sync"]')?.addEventListener("click", () => void syncPoliciesNow());

        // Query-log buttons are delegated from the .view section: the "Load
        // older" button is injected after a fetch, so a direct bind would miss
        // it until the next re-render.
        const view = root.querySelector(".view");
        view?.addEventListener("click", (event) => {
            const act = (event.target as HTMLElement | null)?.closest<HTMLElement>("[data-act]")?.dataset.act;
            if (act === "ql-load") void loadQueryLog(root, false);
            else if (act === "ql-more") void loadQueryLog(root, true);
            else if (act === "cov-load") void loadCoverage(root);
        });

        const searchInput = root.querySelector<HTMLInputElement>("#ql-search");
        searchInput?.addEventListener("input", () => { qlSearch = searchInput.value; });
        const reasonInput = root.querySelector<HTMLInputElement>("#ql-reason");
        reasonInput?.addEventListener("input", () => { qlReason = reasonInput.value; });
    },
};

async function handleClear(): Promise<void> {
    const ok = await confirmModal({
        title: "Remove DNS configuration?",
        danger: true,
        confirmLabel: "Remove",
        body: "<p>The stored credentials on disk will be deleted and the DNS instance becomes unconfigured. Policy sync will report \"unconfigured\" until you connect one again. Policies themselves stay in Homelan's database.</p>",
    });
    if (!ok) return;
    try {
        await store.request<unknown>("/api/v1/dns", { method: "DELETE" });
        queryLog = null; // the page belonged to the removed instance
        toast("DNS configuration removed");
        void store.refreshDns();
    } catch (error) { toast((error as Error).message, "error"); }
}

// ---------------------------------------------------------------------------
// Query log
// ---------------------------------------------------------------------------

async function loadQueryLog(root: Element, older: boolean): Promise<void> {
    const box = root.querySelector<HTMLElement>("#ql-box");
    if (!box) return;
    queryLog = { entries: older && queryLog ? queryLog.entries : [], olderThan: older && queryLog ? queryLog.olderThan : null, error: null, loading: true, exhausted: false };
    box.innerHTML = `<span class="spinner"></span> Loading…`;

    const params = new URLSearchParams();
    params.set("limit", String(PAGE_SIZE));
    if (qlSearch.trim()) params.set("search", qlSearch.trim());
    if (qlReason.trim()) params.set("reason", qlReason.trim());
    const cursor = older && queryLog?.entries.length ? queryLog.entries[queryLog.entries.length - 1].time : null;
    if (cursor) params.set("older_than", cursor);

    try {
        const { entries } = await store.request<{ entries: DnsQueryEntry[] }>(`/api/v1/dns/querylog?${params.toString()}`);
        const merged = older && queryLog ? [...queryLog.entries, ...entries] : entries;
        queryLog = {
            entries: merged,
            olderThan: entries.length === PAGE_SIZE ? (entries[entries.length - 1]?.time ?? null) : null,
            error: null,
            loading: false,
            exhausted: entries.length < PAGE_SIZE,
        };
        box.innerHTML = queryLogTable(queryLog);
    } catch (error) {
        queryLog = { entries: older && queryLog ? queryLog.entries : [], olderThan: older && queryLog ? queryLog.olderThan : null, error: (error as Error).message, loading: false, exhausted: false };
        box.innerHTML = `<div class="notice err">${esc(queryLog.error)}</div>`;
    }
}

function queryLogBlock(dns: DnsStatus): string {
    if (!dns.configured) return `<p class="dim">Configure a DNS instance first.</p>`;
    if (dns.capabilities && !dns.capabilities.queryLog) return `<p class="dim">The connected instance does not serve a query log.</p>`;
    return `
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
            <input id="ql-search" class="input" style="max-width:260px" placeholder="Search domains…" value="${esc(qlSearch)}" />
            <input id="ql-reason" class="input mono" style="max-width:220px" placeholder="Reason (e.g. Filtered…)" value="${esc(qlReason)}" />
            <button class="btn btn-sm" type="button" data-act="ql-load">Load latest</button>
        </div>
        <div id="ql-box">${queryLog ? queryLogTable(queryLog) : `<p class="dim">Press “Load latest” to fetch the most recent ${PAGE_SIZE} queries.</p>`}</div>`;
}

function queryLogTable(page: QueryLogPage): string {
    if (page.loading) return `<span class="spinner"></span> Loading…`;
    if (page.error !== null) return `<div class="notice err">${esc(page.error)}</div>`;
    if (page.entries.length === 0) return `<p class="dim">No queries matched.</p>`;
    const rows = page.entries.map((entry) => `
        <tr>
            <td class="dim mono" style="font-size:12px">${esc(fmtDateTime(entry.time))}</td>
            <td>${entry.clientName ? esc(entry.clientName) : `<span class="mono dim">${esc(entry.client)}</span>`}${entry.clientName ? ` <span class="mono dim" style="font-size:11px">${esc(entry.client)}</span>` : ""}</td>
            <td class="mono">${esc(entry.question.name)} <span class="dim" style="font-size:11px">${esc(entry.question.type)}</span></td>
            <td>${isBlockedReason(entry.reason) ? `<span class="badge err">blocked</span>` : `<span class="badge ok">allowed</span>`}</td>
            <td class="mono dim" style="font-size:12px" title="${esc(entry.reason)}">${esc(entry.reason)}</td>
            <td class="dim mono" style="font-size:12px">${esc(entry.upstream ?? "local")}</td>
        </tr>`).join("");
    const more = page.olderThan !== null && !page.exhausted
        ? `<div style="margin-top:8px"><button class="btn btn-sm" type="button" data-act="ql-more">Load older</button></div>`
        : "";
    return `<div class="table-wrap" style="max-height:480px;overflow-y:auto"><table class="data"><thead><tr><th>Time</th><th>Client</th><th>Question</th><th>Verdict</th><th>Reason</th><th>Upstream</th></tr></thead><tbody>${rows}</tbody></table></div>${more}`;
}

// ---------------------------------------------------------------------------
// Client coverage (commit S, audit §16.6)
// ---------------------------------------------------------------------------

async function loadCoverage(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#cov-box");
    if (!box) return;
    const select = root.querySelector<HTMLSelectElement>("#cov-window");
    const hours = select ? Number(select.value) : 24;
    coverage = { entries: [], windowHours: hours, retentionDays: coverage?.retentionDays ?? 30, error: null, loading: true };
    box.innerHTML = `<span class="spinner"></span> Loading…`;

    try {
        const data = await store.request<{ coverage: DnsCoverageEntry[]; windowHours: number; retentionDays: number }>(`/api/v1/dns/coverage?hours=${hours}`);
        coverage = { entries: data.coverage, windowHours: data.windowHours, retentionDays: data.retentionDays, error: null, loading: false };
        box.innerHTML = coverageBody(coverage);
    } catch (error) {
        coverage = { entries: [], windowHours: hours, retentionDays: coverage?.retentionDays ?? 30, error: (error as Error).message, loading: false };
        box.innerHTML = `<div class="notice err">${esc(coverage.error)}</div>`;
    }
}

function coverageBlock(): string {
    return `
        <p class="card-sub">Which clients are <strong>actually sending DNS queries to Homelan's resolver</strong> in a window — measured from Homelan's own mirrored query log, never a live probe, so the picture stays honest while the instance is unreachable. A device that never appears did not use this DNS at all (DoH, VPN, a hardcoded resolver, or no DNS configured), and no DNS policy can reach it. Coverage is mirrored history: it outlives the instance configuration and is pruned after the retention window.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
            <select id="cov-window" aria-label="DNS coverage period" class="input" style="max-width:180px">
                ${COVERAGE_WINDOWS.map(([hours, label]) => `<option value="${hours}" ${coverage?.windowHours === hours ? "selected" : ""}>${label}</option>`).join("")}
            </select>
            <button class="btn btn-sm" type="button" data-act="cov-load">Load coverage</button>
        </div>
        <div id="cov-box">${coverage ? coverageBody(coverage) : `<p class="dim">Pick a window and press “Load coverage” — no live probe is made; only the mirror is read.</p>`}</div>`;
}

function coverageBody(page: CoverageState): string {
    if (page.loading) return `<span class="spinner"></span> Loading…`;
    if (page.error !== null) return `<div class="notice err">${esc(page.error)}</div>`;

    const retentionNote = page.windowHours > page.retentionDays * 24
        ? `<p class="card-sub" style="color:var(--warn)">The window exceeds the ${page.retentionDays}-day retention — older mirrored rows are pruned, so this can only show what survived.</p>`
        : "";

    const table = page.entries.length === 0
        ? `<p class="dim">No client sent a query to Homelan's DNS in this window — either nothing used this resolver, or the mirror holds nothing for it.</p>`
        : `<div class="table-wrap" style="max-height:360px;overflow-y:auto"><table class="data">
            <thead><tr><th>Client</th><th>Queries</th><th>Blocked</th><th>First seen</th><th>Last seen</th></tr></thead>
            <tbody>${page.entries.map(coverageRow).join("")}</tbody>
        </table></div>`;

    return `${retentionNote}${table}${unobservedBlock(page)}`;
}

function coverageRow(entry: DnsCoverageEntry): string {
    const device = entry.clientDeviceId ? store.state.devices.find((d) => d.id === entry.clientDeviceId) : undefined;
    const name = device?.hostname ?? entry.clientName;
    const label = name
        ? `${esc(name)}${entry.clientIp !== name ? ` <span class="mono dim" style="font-size:11px">${esc(entry.clientIp)}</span>` : ""}`
        : `<span class="mono">${esc(entry.clientIp)}</span>`;
    return `<tr>
        <td>${label}</td>
        <td>${entry.queries}</td>
        <td>${entry.blocked > 0 ? `<span class="badge err">${entry.blocked}</span>` : `<span class="dim">0</span>`}</td>
        <td class="dim mono" style="font-size:12px">${esc(fmtDateTime(entry.firstAt))}</td>
        <td class="dim mono" style="font-size:12px">${esc(fmtDateTime(entry.lastAt))}</td>
    </tr>`;
}

/** Concrete device ids a policy's assignments target (group members expanded). */
function assignedDeviceIds(policyId: string): string[] {
    const policy = store.state.dnsPolicies?.policies.find((p) => p.id === policyId);
    if (!policy) return [];
    const ids: string[] = [];
    for (const assignment of policy.assignments) {
        if (assignment.targetType === "device") {
            ids.push(assignment.targetId);
        } else {
            const group = store.state.groups.find((g) => g.id === assignment.targetId);
            for (const ip of group?.memberIps ?? []) {
                const device = store.state.devices.find((d) => d.ip === ip);
                if (device?.id) ids.push(device.id);
            }
        }
    }
    return [...new Set(ids)];
}

/**
 * Cross-reference: devices that hold a dns_profile policy but did not send a
 * single query to Homelan's resolver in the loaded window. The policy is
 * applied to them in the store, but it cannot take effect until they
 * actually use this DNS — say so plainly rather than implying coverage.
 */
function unobservedBlock(page: CoverageState): string {
    const policies = store.state.dnsPolicies;
    if (!policies || policies.policies.length === 0) return "";

    const observed = new Set(page.entries.map((e) => e.clientDeviceId).filter((id): id is string => id !== null));
    const observedIps = new Set(page.entries.map((e) => e.clientIp));

    const sections = policies.policies
        .map((policy) => {
            const deviceIds = policy.kind === "dns_profile" ? assignedDeviceIds(policy.id) : [];
            const missing = deviceIds
                .map((id) => store.state.devices.find((d) => d.id === id))
                .filter((d): d is DeviceRecord => d !== undefined && d.id != null && !observed.has(d.id) && !observedIps.has(d.ip));
            if (missing.length === 0) return "";
            const names = missing.map((d) => esc(d.hostname ?? d.ip)).join(", ");
            return `<li><strong>${esc(policy.name)}</strong> — ${names} sent no queries to this DNS in the window, so the policy has not taken effect for them yet.</li>`;
        })
        .filter((section) => section !== "")
        .join("");

    if (sections === "") return "";
    return `
        <div class="notice warn" style="margin-top:12px">
            <p><strong>Assigned a policy but not observed using this DNS:</strong></p>
            <ul style="margin:6px 0 0 18px;padding:0">${sections}</ul>
            <p class="dim" style="margin-top:6px">A DNS policy only reaches clients whose queries Homelan's resolver actually sees — these devices bypass it, or have not queried through it in the window (a sleeping laptop is not a bypass; re-check after they wake).</p>
        </div>`;
}

// ---------------------------------------------------------------------------
// Status / enforcement / capabilities
// ---------------------------------------------------------------------------

function statusRow(dns: DnsStatus): string {
    const badge = !dns.configured ? `<span class="badge">not configured</span>`
        : dns.reachable ? `<span class="badge ok">connected</span>`
        : `<span class="badge warn">configured, unreachable</span>`;
    const server = dns.server;
    return `<p>${badge} ${dns.providerId ? `<span class="mono dim">${esc(dns.providerId)}</span>` : ""}</p>
        ${server ? `<p class="card-sub mono" style="font-size:12px">v${esc(server.version)} · dns :${server.dnsPort ?? "?"} · ${server.running ? "running" : "not running"} · protection ${server.protectionEnabled ? `<span class="badge ok">on</span>` : `<span class="badge warn">off${server.protectionDisabledDurationMs ? ` (${Math.round(server.protectionDisabledDurationMs / 60000)}m left)` : ""}</span>`}</p>` : ""}
        ${dns.message ? `<p style="color:var(--err);font-size:12.5px">${esc(dns.message)}</p>` : ""}
        <p class="card-sub">last check: ${esc(fmtDateTime(dns.lastCheckedAt))}</p>`;
}

function enforcementBlock(dns: DnsStatus, policies: DnsPolicyListState | null): string {
    if (!dns.configured) {
        return `<p class="dim">No DNS instance configured — nothing to enforce yet. Save a configuration on the left; policies stay in Homelan's database either way.</p>`;
    }
    const cfg = cfgOf(dns);
    const syncState = policies?.syncState ?? null;
    const revision = policies?.revision ?? 0;
    const policyCount = policies?.policies.length ?? 0;

    const writeNotice = cfg?.enableWriteControl
        ? ""
        : `<div class="notice warn">Write control is <strong>disabled</strong> — Homelan reads this instance but never changes it. Policy sync will report "skipped" until you enable write control above.</div>`;

    // Policy changed since the last successful sync? Say so plainly.
    const drift = syncState !== null && syncState.policyRevision !== revision
        ? `<p class="card-sub" style="color:var(--warn)">Policy revision ${revision} is ahead of the last synced revision ${syncState.policyRevision} — changes converge on the timer, or press “Sync now”.</p>`
        : "";

    const lastSync = syncState === null
        ? `<p class="card-sub">Never synced against this instance. ${syncStateBadge(null)}</p>`
        : `<p class="card-sub">Last sync: ${esc(fmtDateTime(syncState.lastSyncAt))} · revision ${syncState.policyRevision} · ${syncState.appliedRules.length} rule(s) applied ${syncStateBadge(syncState)}</p>
           ${syncState.error ? `<p style="color:var(--err);font-size:12.5px">${esc(syncState.error)}</p>` : ""}`;

    return `
        ${writeNotice}
        <p class="card-sub">${policyCount} polic${policyCount === 1 ? "y" : "ies"} in Homelan's store · current revision ${revision}</p>
        ${lastSync}
        ${drift}
        <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
            <button class="btn btn-sm" type="button" data-act="dns-sync">${iconSvg(Play, "", 12)} Sync now</button>
        </div>
        <p class="card-sub" style="margin-top:8px">Syncs converge on a timer; “Sync now” runs one immediately and reports exactly what happened — including refusals when the instance holds rules Homelan did not write.</p>`;
}

function capabilityBlock(dns: DnsStatus): string {
    const caps = dns.capabilities;
    if (!caps) return `<p class="dim">No detection run yet. Save the configuration or press <strong>Test connection</strong> — PortWatch probes for real features and records what exists.</p>`;
    const rows: Array<[string, boolean]> = [
        ["Query log", caps.queryLog],
        ["Clients", caps.clients],
        ["Filtering status", caps.filtering],
        ["Rewrites", caps.rewrites],
        ["Access list", caps.accessList],
        ["Blocked services", caps.blockedServices],
        ["Statistics", caps.stats],
    ];
    return `<div class="table-wrap"><table class="data"><tbody>
        ${rows.map(([label, ok]) => `<tr><td>${esc(label)}</td><td>${ok ? `<span class="badge ok">supported</span>` : `<span class="badge">unavailable</span>`}</td></tr>`).join("")}
    </tbody></table></div>`;
}

export default module;
