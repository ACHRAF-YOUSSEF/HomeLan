/**
 * DNS-view shared pieces (commit R): the verbatim limitations wording the
 * audit's Phase 3 exit criteria demand, and the manual-sync action with its
 * honest outcome reporting. Both the DNS view and the DNS Policies view use
 * them so the wording can never drift between views.
 */
import type { DnsPolicySyncReport, DnsSyncStateRecord } from "../../shared/types";
import { store } from "../store";
import { esc, toast } from "../ui";

/**
 * The bypass limitations, stated verbatim (audit §19: "DoH/DoT/VPN/hardcoded-IP
 * limitations stated verbatim in the UI"). These are limitations of DNS
 * itself — no DNS-based product can block them, and Homelan never claims one.
 */
export const DNS_LIMITS_HTML = `
    <p class="card-sub">DNS restrictions are <strong>DNS-level</strong>: a blocked domain fails to resolve for that device, but the device keeps its full network connection. Homelan never labels a restriction as the device being "blocked" or "disconnected" — it isn't.</p>
    <p class="card-sub"><strong>These restrictions do NOT apply when a device:</strong></p>
    <ul style="margin:4px 0 10px 18px;font-size:13px;color:var(--text-dim)">
        <li>uses <strong>DNS-over-HTTPS (DoH)</strong> or <strong>DNS-over-TLS (DoT)</strong> — browsers and apps can enable encrypted DNS by default, and those queries never reach Homelan;</li>
        <li>connects through a <strong>VPN</strong> — name resolution happens inside the tunnel;</li>
        <li>uses a <strong>hardcoded DNS server</strong> (e.g. 1.1.1.1) instead of the network's DNS;</li>
        <li>is not using Homelan's DNS at all (another resolver, or no DNS configured).</li>
    </ul>
    <p class="card-sub">These are limitations of DNS itself, not of Homelan. Only a gateway/firewall that controls the traffic itself could cover them — that is outside Homelan's scope in this deployment profile (routing stays on your gateway).</p>`;

/** One-line reminder for views that are not the DNS view. */
export const DNS_LIMITS_NOTE = "Policies enforce DNS-level restrictions only: devices keep their network connection, and DoH/DoT, VPNs, and hardcoded DNS servers bypass DNS restrictions entirely. See the DNS view for the full wording.";

export function syncStateBadge(state: DnsSyncStateRecord | null): string {
    if (state === null) return `<span class="badge">never synced</span>`;
    const cls = state.status === "synced" ? "ok" : state.status === "failed" ? "err" : state.status === "skipped" ? "warn" : "";
    const detail = state.status === "failed" && state.error ? ` title="${esc(state.error)}"` : "";
    return `<span class="badge ${cls}"${detail}>${esc(state.status)}${state.lastSyncAt ? ` · rev ${state.policyRevision}` : ""}</span>`;
}

/**
 * POST /api/v1/dns/policies/sync and report exactly what happened — every
 * outcome gets its own honest message; nothing is presented as success.
 */
export async function syncPoliciesNow(): Promise<DnsPolicySyncReport | null> {
    try {
        const report = await store.request<DnsPolicySyncReport>("/api/v1/dns/policies/sync", { method: "POST", body: {} });
        switch (report.outcome) {
            case "synced": {
                const failures = report.verification?.failures.length ?? 0;
                const verified = report.verification ? `, verification checked ${report.verification.checked}` : "";
                if (failures > 0) toast(`Synced, but ${failures} verification failure(s): ${report.verification?.failures.map((f) => `${f.clientName}/${f.domain} expected ${f.expected}, got ${f.actualReason}`).join("; ")}`, "error", 9000);
                else toast(`Synced — ${report.rules} rule(s) across ${report.clients} client(s)${verified}`, "success", 6000);
                break;
            }
            case "no_change":
                toast("Instance already matches policy — nothing written", "info");
                break;
            case "skipped":
                toast("Sync skipped — write control is disabled in the DNS configuration", "error", 6000);
                break;
            case "refused":
                toast(`Sync refused — the instance's rule slot holds rules Homelan did not apply (${esc(report.error ?? "foreign rules")}). They were left untouched.`, "error", 9000);
                break;
            case "unconfigured":
                toast("No DNS instance configured — nothing to sync", "error", 6000);
                break;
            case "failed":
                toast(`Sync failed: ${report.error ?? "unknown error"}`, "error", 9000);
                break;
        }
        if (report.skippedTargets.length > 0) {
            toast(`${report.skippedTargets.length} assignment target(s) no longer exist: ${report.skippedTargets.join(", ")}`, "error", 8000);
        }
        await store.refreshDnsPolicies();
        return report;
    } catch (error) {
        toast((error as Error).message, "error", 6000);
        return null;
    }
}