import { Building2, Radar } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { OfficeProbeResult, OfficeProbeHostResult, OfficeResource } from "../../shared/types";
import { esc, fmtDateTime, iconSvg, timeAgo, toast } from "../ui";

/**
 * Office view (Phase 6, commit AC): the office inventory derived from
 * open ports — printers, file servers, remote-desktop hosts, databases —
 * plus the probe that feeds it.
 *
 * Honesty rules this view enforces in its wording (audit §14.8):
 *  * a resource is a device with an open office port, and every role next
 *    to it is a *suggestion* with its evidence ports — the view never
 *    presents a guess as a classification, and it never changes a
 *    device's category (that stays the operator's call, in Devices);
 *  * an unprobed or failed probe is stated as such — never rendered as
 *    "no office services";
 *  * the probe's own scope (the preset) is shown, so the list is never
 *    mistaken for a full port audit.
 */

// The last probe's summary lives outside render() so live re-renders never
// wipe it mid-read — the same pattern as the security anomaly feed. The
// probe region is updated by direct DOM manipulation while it runs; the
// finished state is picked up by the store's own notifications too.
let lastProbe: OfficeProbeResult | null = null;
let probeError: string | null = null;
let probing = false;

const module: ViewModule = {
    id: "office",
    title: "Office",
    subtitle: "Office resources are suggestions derived from open ports — evidence for the operator to confirm, never automatic classifications.",
    icon: Building2,

    render(state) {
        const canProbe = state.role === "operator" || state.role === "admin";
        return `
        ${canProbe ? probeCard() : ""}
        <div class="card" style="margin-top:16px">
            <h3>${iconSvg(Building2, "", 15)} Office resources</h3>
            <p class="card-sub">Devices whose open ports include office services. Each role carries the ports that evidence it — confirm before you trust a suggestion.</p>
            ${resourcesBlock(state.officeResources)}
        </div>

        <div class="card" style="margin-top:16px">
            <h3>How to read this list</h3>
            <ul style="margin:4px 0 10px 18px;font-size:13px;color:var(--text-dim)">
                <li>a resource appears when a port scan found an <strong>office-preset port open</strong> (printer 515/631/9100, SMB 139/445, RDP 3389, VNC 5900, SSH 22, databases 3306/5432/1433/27017/6379);</li>
                <li>role chips are <strong>suggestions with evidence</strong> — an open 631 suggests a printer, it does not prove one, and nothing here re-categorizes a device;</li>
                <li>probe evidence merges into a device's open ports and is never discarded by a narrower scan;</li>
                <li>hosts that fail to probe are reported as failures, never as clean machines.</li>
            </ul>
        </div>`;
    },

    bind(root) {
        root.querySelector('[data-act="office-probe"]')?.addEventListener("click", () => void runProbe(root));
    },
};

// ---------------------------------------------------------------------------
// Probe card
// ---------------------------------------------------------------------------

function probeCard(): string {
    return `
    <div class="card">
        <h3>${iconSvg(Radar, "", 15)} Probe for office services</h3>
        <p class="card-sub">Scans the office port preset on the hosts you name — or on every known device when the list is empty. One bounded probe per host; open ports are merged into the device evidence.</p>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <input class="input" id="office-probe-hosts" type="text" placeholder="10.0.0.5, 10.0.0.20 (empty = all known devices)" style="flex:1;min-width:220px" />
            <button class="btn btn-primary" data-act="office-probe" ${probing ? "disabled" : ""}>${iconSvg(Radar, "", 14)} Probe</button>
        </div>
        <div data-act="office-probe-region">${probeRegionHtml()}</div>
    </div>`;
}

function probeRegionHtml(): string {
    const status = probing
        ? `<span class="badge warn">probing…</span>`
        : lastProbe
          ? `<span class="badge ok">last probe: ${lastProbe.targetCount} host(s), ${lastProbe.hosts.reduce((n, h) => n + h.openPorts.length, 0)} open office port(s)</span>`
          : `<span class="badge">no probe run yet</span>`;
    const error = probeError !== null
        ? `<p class="card-sub" style="color:var(--err);margin-top:8px">Probe failed: ${esc(probeError)}</p>`
        : "";
    return `${status}${error}${lastProbe && !probing ? probeSummary(lastProbe) : ""}`;
}

function probeSummary(probe: OfficeProbeResult): string {
    const scope = probe.targetMode === "explicit"
        ? "explicit targets"
        : `all known devices${probe.truncated ? " (truncated to the probe cap)" : ""}`;
    const rows = probe.hosts.map((host) => probeHostRow(host)).join("");
    return `
    <p class="card-sub" style="margin-top:10px">Scope: ${esc(scope)} · preset: ${probe.presetPorts.length} ports (${esc(probe.presetPorts.join(", "))})</p>
    <table style="width:100%;font-size:13px">
        <thead><tr><th style="text-align:left">Host</th><th style="text-align:left">Result</th></tr></thead>
        <tbody>${rows}</tbody>
    </table>`;
}

function probeHostRow(host: OfficeProbeHostResult): string {
    let result: string;
    if (host.error !== null) {
        result = `<span class="badge warn">failed</span> <span class="dim">${esc(host.error)}</span>`;
    } else if (host.openPorts.length === 0) {
        result = `<span class="dim">no office ports open</span>`;
    } else {
        const chips = host.roles
            .map((role) => `<span class="badge ok" title="suggested from open ports ${esc(role.evidencePorts.join(", "))}">${esc(role.suggestion)}</span>`)
            .join(" ");
        const persisted = host.persisted ? "" : ` <span class="dim" title="${esc(host.persistNote ?? "not persisted")}">(not persisted)</span>`;
        result = `<span class="mono">${esc(host.openPorts.join(", "))}</span> ${chips}${persisted}`;
    }
    return `<tr><td class="mono">${esc(host.host)}</td><td>${result}</td></tr>`;
}

async function runProbe(root: Element): Promise<void> {
    const input = root.querySelector<HTMLInputElement>("#office-probe-hosts");
    const raw = input?.value.trim() ?? "";
    const hosts = raw === "" ? undefined : raw.split(",").map((h) => h.trim()).filter((h) => h !== "");
    const region = root.querySelector<HTMLElement>('[data-act="office-probe-region"]');
    const button = root.querySelector<HTMLButtonElement>('[data-act="office-probe"]');

    probing = true;
    probeError = null;
    if (button) button.disabled = true;
    if (region) region.innerHTML = probeRegionHtml();

    try {
        const result = await store.probeOffice(hosts);
        lastProbe = result;
        const open = result.hosts.reduce((n, h) => n + h.openPorts.length, 0);
        const failed = result.hosts.filter((h) => h.error !== null).length;
        toast(`Probe finished: ${result.targetCount} host(s), ${open} open office port(s)${failed > 0 ? `, ${failed} failed` : ""}`, failed > 0 ? "info" : "success", 5000);
    } catch (error) {
        probeError = (error as Error).message;
        toast(`Probe failed: ${probeError}`, "error", 6000);
    } finally {
        probing = false;
        if (button) button.disabled = false;
        if (region) region.innerHTML = probeRegionHtml();
    }
}

// ---------------------------------------------------------------------------
// Resource list
// ---------------------------------------------------------------------------

function resourcesBlock(resources: OfficeResource[] | null): string {
    if (resources === null) return `<p class="dim">loading…</p>`;
    if (resources.length === 0) {
        return `<p class="dim">No office resources yet. Run a discovery sweep, then probe the devices above — open office ports become resources here. An empty list means "nothing probed open yet", not "no office machines".</p>`;
    }
    return resources.map((resource) => resourceCard(resource)).join("");
}

function resourceCard(resource: OfficeResource): string {
    const label = resource.name ?? resource.hostname ?? resource.ip;
    const roleChips = resource.roles
        .map((role) => `<span class="badge ok" title="suggested from open ports ${esc(role.evidencePorts.join(", "))} — evidence, not proof">${esc(role.suggestion)}${role.evidencePorts.length > 1 ? ` (${role.evidencePorts.length})` : ""}</span>`)
        .join(" ");
    const hints = resource.hints
        .map((hint) => `<span class="badge" title="${esc(hint.suggestion)}">${esc(hint.port)} · ${esc(hint.service)}</span>`)
        .join(" ");
    return `
    <div class="card" style="margin-top:12px">
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <strong class="mono">${esc(label)}</strong>
            <span class="dim mono">${esc(resource.ip)}</span>
            ${resource.trusted ? `<span class="badge ok" title="Operator marked this device trusted">trusted</span>` : ""}
            <span class="badge" title="Device category as the operator set it — suggestions never change it">${esc(resource.category)}</span>
            <span class="dim" style="margin-left:auto;font-size:12px">last seen ${esc(timeAgo(resource.lastSeen))}</span>
        </div>
        <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">${roleChips}</div>
        <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">${hints}</div>
        <p class="card-sub" style="margin-top:6px;font-size:12px">open office ports: <span class="mono">${esc(resource.officePorts.join(", "))}</span> · last observation ${esc(fmtDateTime(resource.lastSeen))} — the full record lives in Devices</p>
    </div>`;
}

export default module;