import { Activity, Eye, RefreshCw, ShieldExclamationPoint } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { AlertRecord, EngineAnomaly, SecurityAnomaliesResponse, SecurityLoopReport, SecurityStatusResponse } from "../../shared/types";
import { esc, fmtDateTime, iconSvg, timeAgo, toast } from "../ui";

/**
 * Security view (Phase 5, commit Z): the detection loop's health, the
 * engine's live anomaly ring (forwarded verbatim), and the suspicion list —
 * the security-kind alerts the loop folds into the alert model.
 *
 * Honesty rules this view enforces in its wording (audit §14.8, §18):
 *  * every finding is a labeled suspicion, never a "confirmed attack";
 *    heuristic rows carry their confidence label, deterministic ones show
 *    why they carry none (inputs are facts, not estimates);
 *  * an open port is an exposure finding, not evidence of compromise;
 *  * the engine section sees only what capture sees — the §18 visibility
 *    note is in view at all times, and an unconfigured engine is stated
 *    as "never probed", never rendered as a clean bill of health;
 *  * the anomaly ring is per-session and the engine never persists; the
 *    suspicion list (SQLite) is what survives a restart.
 */

// The anomaly feed is loaded on demand and kept outside render() so live
// re-renders (which rebuild .view from store state) never wipe it — the
// same pattern as the traffic flows table and the router diagnostics.
interface AnomaliesPage {
    anomalies: EngineAnomaly[];
    error: string | null;
    loading: boolean;
}
let anomaliesPage: AnomaliesPage | null = null;

const KIND_LABELS: Record<string, string> = {
    ip_conflict: "IP conflict",
    arp_anomaly: "ARP anomaly",
    rogue_dhcp: "rogue DHCP",
    dns_anomaly: "DNS anomaly",
    suspicious_service: "suspicious service",
};

const module: ViewModule = {
    id: "security",
    title: "Security",
    subtitle: "Suspicion, not certainty: detectors raise labeled findings with evidence — nothing here claims a confirmed attack.",
    icon: ShieldExclamationPoint,

    render(state) {
        const sec = state.security;

        return `
        <div class="grid cols-2">
            <div class="card">
                <h3>${iconSvg(Activity, "", 15)} Detection loop</h3>
                ${loopBlock(sec)}
            </div>
            <div class="card">
                <h3>${iconSvg(Eye, "", 15)} Engine anomaly feed</h3>
                ${anomalyBlock(sec)}
            </div>
        </div>

        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(ShieldExclamationPoint, "", 15)} Suspicion list</h3>
            <p class="card-sub">Detector findings folded into the alert model — persisted in SQLite, so they survive restarts (the engine's ring does not). Live updates arrive over the same channel as everything else.</p>
            ${suspicionsBlock(state.alerts)}
        </div>

        <div class="card" style="margin-top:16px">
            <h3>Reading these findings</h3>
            <ul style="margin:4px 0 10px 18px;font-size:13px;color:var(--text-dim)">
                <li>heuristic findings (engine anomalies, DNS statistics) carry a <strong>confidence label</strong> — a suspicion worth a look, never proof of an attack;</li>
                <li>suspicious-service findings are <strong>deterministic</strong>: an explicit scan result joined against a curated list. That is why they carry no confidence label — and why an open port is an <strong>exposure finding, not evidence of compromise</strong>;</li>
                <li>the engine section observes only what capture can see. On a switched LAN that excludes unicast between other devices without SPAN/TAP — an empty feed is this limit, <em>not</em> a clean bill of health;</li>
                <li>dismissal is respected: a dismissed suspicion re-arms at most once per cooldown hour, never every tick.</li>
            </ul>
            ${sec ? `<p class="mono dim" style="font-size:12px">engine: “${esc(sec.visibilityNote)}”</p>` : ""}
        </div>`;
    },

    bind(root) {
        root.querySelector('[data-act="sec-refresh"]')?.addEventListener("click", () => void store.refreshSecurity());
        root.querySelector('[data-act="sec-scan"]')?.addEventListener("click", () => void runScan());
        root.querySelector('[data-act="sec-anomalies-load"]')?.addEventListener("click", () => void loadAnomalies(root));

        for (const button of root.querySelectorAll<HTMLButtonElement>('[data-act="sec-ack"]')) {
            button.addEventListener("click", async () => {
                const id = button.dataset.id ?? "";
                try {
                    const updated = await store.request<AlertRecord>(`/api/v1/alerts/${id}/ack`, { method: "POST" });
                    store.applyAlert(updated);
                    toast(`Acknowledged alert #${id} — it stays in the list, out of the open badge`);
                } catch (error) { toast((error as Error).message, "error"); }
            });
        }
        for (const button of root.querySelectorAll<HTMLButtonElement>('[data-act="sec-dismiss"]')) {
            button.addEventListener("click", async () => {
                const id = button.dataset.id ?? "";
                try {
                    const updated = await store.request<AlertRecord>(`/api/v1/alerts/${id}/dismiss`, { method: "POST" });
                    store.applyAlert(updated);
                    toast(`Dismissed alert #${id} — a re-arming suspicion waits out the cooldown`);
                } catch (error) { toast((error as Error).message, "error"); }
            });
        }
    },
};

// ---------------------------------------------------------------------------
// Detection loop card
// ---------------------------------------------------------------------------

function loopBlock(sec: SecurityStatusResponse | null): string {
    if (sec === null) return `<p class="dim">loading…</p>`;
    const loop = sec.loop;
    const badge = loop.running ? `<span class="badge ok">polling</span>` : `<span class="badge warn">stopped</span>`;
    const lastRun = loop.lastRunAt === null
        ? `<p class="card-sub">No tick has run yet.</p>`
        : `<p class="card-sub">last tick ${esc(fmtDateTime(loop.lastRunAt))} · ${loop.raisedTotal} alert(s) raised this session</p>`;
    const errorLine = loop.lastError !== null
        ? `<p style="color:var(--err);font-size:12.5px">${esc(loop.lastError)}</p>`
        : "";

    return `
        <p>${badge}
            <button class="btn btn-sm btn-ghost" type="button" data-act="sec-refresh" title="Re-read the loop status">${iconSvg(RefreshCw, "", 12)} Refresh</button>
        </p>
        ${lastRun}
        ${errorLine}
        ${loop.lastReport ? sectionReport(loop.lastReport, sec.engineConfigured) : `<p class="card-sub">No report yet — press “Run checks now” for an immediate tick.</p>`}
        <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
        <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
            <button class="btn btn-sm btn-primary" type="button" data-act="sec-scan">${iconSvg(Activity, "", 12)} Run checks now</button>
        </div>
        <p class="card-sub" style="margin-top:8px">The loop runs on its own timer (60 s); this button runs one tick immediately. Each section is self-healing — a failure in one never blocks the others, and nothing is ever simulated.</p>`;
}

function sectionReport(report: SecurityLoopReport, engineConfigured: boolean): string {
    const row = (name: string, body: string): string => `<tr><td style="white-space:nowrap">${name}</td><td>${body}</td></tr>`;
    const engineBody = !engineConfigured
        ? `<span class="dim">no-op — the engine is unconfigured (never probed; nothing simulated)</span>`
        : report.engine.ok
          ? `<span class="mono">${report.engine.fetched}</span> fetched · <span class="mono">${report.engine.raised}</span> raised`
          : `<span style="color:var(--err)">${esc(report.engine.error ?? "unknown error")}</span>`;
    const dnsBody = report.dns.ok
        ? `<span class="mono">${report.dns.clients}</span> client(s) in window · <span class="mono">${report.dns.findings}</span> finding(s) · <span class="mono">${report.dns.raised}</span> raised`
        : `<span style="color:var(--err)">${esc(report.dns.error ?? "unknown error")}</span>`;
    const servicesBody = report.services.ok
        ? `<span class="mono">${report.services.checked}</span> device(s) with open ports checked · <span class="mono">${report.services.findings}</span> finding(s) · <span class="mono">${report.services.raised}</span> raised`
        : `<span style="color:var(--err)">${esc(report.services.error ?? "unknown error")}</span>`;

    return `<div class="table-wrap"><table class="data"><tbody>
        ${row("engine", engineBody)}
        ${row("dns", dnsBody)}
        ${row("services", servicesBody)}
    </tbody></table></div>`;
}

async function runScan(): Promise<void> {
    try {
        const { report } = await store.request<{ report: SecurityLoopReport }>("/api/v1/security/scan", { method: "POST" });
        const parts = [`${report.engine.raised} engine`, `${report.dns.raised} dns`, `${report.services.raised} services`];
        const failed = [!report.engine.ok && "engine", !report.dns.ok && "dns", !report.services.ok && "services"].filter(Boolean);
        toast(
            `Security tick done — ${report.raised} alert(s) raised (${parts.join(", ")})${failed.length ? `; failing section(s): ${failed.join(", ")} — see the report` : ""}`,
            report.ok ? "success" : "error",
            8000,
        );
        await store.refreshSecurity();
    } catch (error) {
        toast((error as Error).message, "error", 9000);
    }
}

// ---------------------------------------------------------------------------
// Engine anomaly feed card
// ---------------------------------------------------------------------------

function anomalyBlock(sec: SecurityStatusResponse | null): string {
    if (sec === null) return `<p class="dim">loading…</p>`;
    if (!sec.engineConfigured) {
        return `<p class="dim">The engine command API is not configured — the anomaly feed was never probed, so there is nothing to show (and nothing simulated). Set <span class="mono">HOMELAN_ENGINE_URL</span> / <span class="mono">HOMELAN_ENGINE_TOKEN</span> and start a capture: findings then arrive here live and are folded into the suspicion list below.</p>`;
    }
    return `
        <p class="card-sub">The engine's live anomaly ring, forwarded verbatim — per-session state the engine never persists; what matters long-term is the suspicion list below, which survives restarts.</p>
        <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
            <button class="btn btn-sm" type="button" data-act="sec-anomalies-load">${iconSvg(Eye, "", 12)} Load current findings</button>
        </div>
        <div id="sec-anom-box" style="margin-top:10px">${anomaliesBody()}</div>`;
}

const ANOMALIES_EMPTY_HTML = `<p class="dim">No findings in the current session's ring. The engine raises nothing it has not observed — and on a switched LAN it can only observe what the §18 note describes.</p>`;

function anomaliesBody(): string {
    if (anomaliesPage === null) return `<p class="dim">Press “Load current findings” to query the engine. An empty ring is what an idle capture looks like — remember the visibility limit below before reading it as “nothing is happening”.</p>`;
    if (anomaliesPage.loading) return `<span class="spinner"></span> Loading…`;
    if (anomaliesPage.error !== null) return `<div class="notice err">${esc(anomaliesPage.error)}</div>`;
    if (anomaliesPage.anomalies.length === 0) return ANOMALIES_EMPTY_HTML;
    const rows = anomaliesPage.anomalies.map(anomalyRow).join("");
    return `<div class="table-wrap" style="max-height:360px;overflow-y:auto"><table class="data">
        <thead><tr><th>Kind</th><th>Subject</th><th>What was observed</th><th>Confidence</th><th>Seen</th></tr></thead>
        <tbody>${rows}</tbody>
    </table></div>`;
}

function anomalyRow(a: EngineAnomaly): string {
    return `<tr>
        <td>${esc(KIND_LABELS[a.kind] ?? a.kind)}</td>
        <td class="mono dim" style="font-size:12px">${esc(a.key)}</td>
        <td>${esc(a.summary)}<br /><span class="dim" style="font-size:12px">${esc(a.detail)}</span></td>
        <td><span class="badge" title="heuristic confidence — a suspicion, not a confirmed attack">${esc(a.confidence)}</span></td>
        <td class="dim" title="first ${esc(fmtDateTime(a.first_at))} → last ${esc(fmtDateTime(a.last_at))}">×${a.count}<br />${timeAgo(a.last_at)}</td>
    </tr>`;
}

async function loadAnomalies(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#sec-anom-box");
    if (!box) return;
    anomaliesPage = { anomalies: [], error: null, loading: true };
    box.innerHTML = `<span class="spinner"></span> Loading…`;
    try {
        const data = await store.request<SecurityAnomaliesResponse>("/api/v1/security/anomalies");
        anomaliesPage = { anomalies: data.anomalies, error: null, loading: false };
        box.innerHTML = anomaliesBody();
    } catch (error) {
        // Unreachable/misbehaving engine: its own error travels, verbatim.
        anomaliesPage = { anomalies: [], error: (error as Error).message, loading: false };
        box.innerHTML = `<div class="notice err">${esc(anomaliesPage.error)}</div>`;
    }
}

// ---------------------------------------------------------------------------
// Suspicion list card
// ---------------------------------------------------------------------------

/** Security-kind alerts only — unknown_device belongs to the Devices view. */
function suspicionAlerts(alerts: AlertRecord[]): AlertRecord[] {
    return alerts.filter((a) => a.kind !== "unknown_device");
}

function suspicionsBlock(alerts: AlertRecord[]): string {
    const rows = suspicionAlerts(alerts);
    if (rows.length === 0) {
        return `<p class="dim">No suspicion alerts. Detectors raise nothing when nothing is observed; when they do, each finding lands here with its evidence, confidence label, and subject — a suspicion to review, never a verdict.</p>`;
    }
    return `<div class="table-wrap" style="max-height:480px;overflow-y:auto"><table class="data">
        <thead><tr><th>Subject</th><th>Kind</th><th>Finding</th><th>Detector</th><th>Raised</th><th></th></tr></thead>
        <tbody>${rows.map(suspicionRow).join("")}</tbody>
    </table></div>`;
}

function suspicionRow(a: AlertRecord): string {
    const confidence = a.confidence !== null
        ? `<span class="badge" title="heuristic confidence — a suspicion, not a confirmed attack">${esc(a.confidence)}</span> `
        : `<span class="badge" title="deterministic inputs (scan result × curated list) — no confidence label needed">deterministic</span> `;
    const subject = a.deviceIp !== null
        ? `${esc(a.targetLabel)}<br /><span class="mono dim" style="font-size:11px">${esc(a.deviceIp)}</span>`
        : esc(a.targetLabel);
    const evidence = a.evidence !== null
        ? `<details style="margin-top:4px"><summary class="dim" style="font-size:12px;cursor:pointer">evidence</summary><pre class="mono dim" style="font-size:11px;white-space:pre-wrap;margin:4px 0 0">${esc(JSON.stringify(a.evidence, null, 2))}</pre></details>`
        : "";
    const actions = `
        ${a.status === "open" ? `<button class="btn btn-sm btn-ghost" data-act="sec-ack" data-id="${a.id}">Ack</button>` : ""}
        ${a.status !== "dismissed" ? `<button class="btn btn-sm btn-ghost" data-act="sec-dismiss" data-id="${a.id}">Dismiss</button>` : ""}`;
    const status = a.status === "open" ? "" : ` <span class="badge ${a.status === "acknowledged" ? "warn" : ""}">${esc(a.status)}</span>`;
    return `<tr>
        <td>${subject}</td>
        <td style="white-space:nowrap">${esc(KIND_LABELS[a.kind] ?? a.kind)}${status}</td>
        <td>${confidence}${esc(a.message)}${evidence}</td>
        <td class="dim mono" style="font-size:12px">${esc(a.detector)}</td>
        <td class="dim">${timeAgo(a.createdAt)}</td>
        <td style="white-space:nowrap">${actions}</td>
    </tr>`;
}

export default module;