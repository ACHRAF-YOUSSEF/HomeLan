import { Network } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type { DeviceRecord } from "../../shared/types";
import { esc, timeAgo } from "../ui";

let selectedIp: string | null = null;

const W = 920;
const H = 540;
const CX = W / 2;
const CY = 64; // gateway position

const module: ViewModule = {
    id: "topology",
    title: "Network Topology",
    subtitle: "Star view inferred from discovery sweeps: the gateway at the centre-top, every seen device around it. Positions are illustrative, not measured.",
    icon: Network,
    render(state) {
        const devices = state.devices.slice(0, 48); // keep the SVG legible; registry keeps growing past this
        return `
            <div class="card" style="padding:0;overflow:hidden">
                <svg class="topo-svg" viewBox="0 0 ${W} ${H}" id="topo-svg">${buildSvg(devices, state.info?.gateway?.address ?? null)}</svg>
            </div>
            <div class="card" style="margin-top:14px" id="topo-detail">${detailPanel(state, selectedIp)}</div>`;
    },

    bind(root) {
        root.querySelector<SVGSVGElement>("#topo-svg")?.addEventListener("click", (event) => {
            const node = (event.target as Element | null)?.closest<SVGGElement>("[data-ip]");
            if (!node) return;
            selectedIp = selectedIp === node.dataset.ip ? null : node.dataset.ip ?? null;
            rerenderDetail();
            highlight();
        });
    },
};

function buildSvg(devices: DeviceRecord[], gatewayIp: string | null): string {
    const parts: string[] = [];

    // Links first so nodes paint on top.
    for (const d of devices) {
        const pos = ringPosition(devices.indexOf(d), devices.length);
        const stroke = d.reachable ? "rgba(79,156,249,.45)" : "rgba(107,114,128,.25)";
        const dash = d.reachable ? "" : `stroke-dasharray="4 5"`;
        parts.push(`<line x1="${CX}" y1="${CY + 34}" x2="${pos.x}" y2="${pos.y}" stroke="${stroke}" stroke-width="1.4" ${dash}/>`);
    }

    // Gateway node.
    parts.push(gatewayNode(gatewayIp));

    // Device nodes on the ring.
    devices.forEach((d, i) => {
        const pos = ringPosition(i, devices.length);
        const statusColor = d.internetAccess === "blocked" ? "#f87171" : d.reachable ? "#34d399" : "#6b7280";
        parts.push(`
            <g class="topo-node" data-ip="${esc(d.ip)}" transform="translate(${pos.x - 56},${pos.y - 22})" style="cursor:pointer">
                <rect width="112" height="44" rx="9"/>
                <circle cx="16" cy="22" r="5" fill="${statusColor}"/>
                <text class="topo-label" x="30" y="18">${esc(label(d))}</text>
                <text class="topo-sub" x="30" y="34">${esc(d.ip)}</text>
            </g>`);
    });

    return parts.join("");
}

function ringPosition(index: number, total: number): { x: number; y: number } {
    // Devices sit on two arcs below the gateway, spread by index.
    const cols = Math.min(Math.max(total, 1), 8);
    const col = index % cols;
    const row = Math.floor(index / cols);
    const x = ((col + 0.5) / cols) * (W - 140) + 70;
    const y = CY + 130 + row * 96;
    return { x, y };
}

function gatewayNode(ip: string | null): string {
    const label = ip ? `Gateway · ${ip}` : "Gateway (undetected)";
    return `
        <g transform="translate(${CX - 90},${CY - 24})">
            <rect width="180" height="58" rx="12" fill="#232a36" stroke="#4f9cf9" stroke-width="1.5"/>
            <circle cx="24" cy="29" r="6" fill="${ip ? "#4f9cf9" : "#6b7280"}"/>
            <text class="topo-label" x="42" y="25" style="font-weight:700">${esc(label)}</text>
            <text class="topo-sub" x="42" y="43">internet uplink</text>
        </g>`;
}

function label(d: DeviceRecord): string {
    const text = d.name ?? d.hostname ?? (d.vendor ? d.vendor.split(" ").slice(0, 2).join(" ") : "device");
    return text.length > 13 ? `${text.slice(0, 12)}…` : text;
}

/**
 * Labels open ports with well-known service names when a seed matches
 * (commit L). The label is a hint for the operator, never proof of what
 * runs on the port; unmatched ports stay bare numbers.
 */
function openPortsLabel(ports: number[] | null | undefined): string {
    if (!ports || ports.length === 0) return "not scanned";
    const seeds = new Map(
        store.state.services.filter((s) => s.protocol === "tcp").map((s) => [s.port, s.name] as const),
    );
    return ports.map((port) => {
        const name = seeds.get(port);
        return name ? `${port} (${name})` : String(port);
    }).join(", ");
}

function detailPanel(state: Parameters<typeof module.render>[0], ip: string | null): string {
    if (!ip) return `<p class="dim">Select a node to inspect it. Reachable devices are linked with solid lines; missing-from-last-sweep devices appear dashed (offline ≠ deleted).</p>`;
    const d = state.devices.find((x) => x.ip === ip);
    if (!d) return `<p class="dim">Device ${esc(ip)} is not in the current registry.</p>`;

    const rows: Array<[string, string]> = [
        ["IP", d.ip],
        ["Hostname", d.hostname ?? "—"],
        ["MAC", d.mac ?? "—"],
        ["Vendor (OUI estimate)", d.vendor ?? "unknown"],
        ["Category", d.category],
        ["Trusted", d.trusted ? "yes" : "no"],
        ["Connection", d.reachable ? "online (last sweep)" : `offline (since ${timeAgo(d.lastSeen)})`],
        ["Internet access", d.internetAccess + (d.blockReason ? ` — ${d.blockReason}` : "")],
        ["Open ports", openPortsLabel(d.openPorts)],
    ];

    return `<table class="data" style="font-size:12.5px"><tbody>
        ${rows.map(([k, v]) => `<tr><td class="dim" style="width:180px">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join("")}
    </tbody></table>`;
}

function rerenderDetail(): void {
    const panel = document.getElementById("topo-detail");
    if (panel) panel.innerHTML = detailPanel(store.state, selectedIp);
}

function highlight(): void {
    for (const node of document.querySelectorAll<SVGGElement>(".topo-node")) {
        node.querySelector("rect")?.setAttribute("stroke", node.dataset.ip === selectedIp ? "#4f9cf9" : "");
        node.querySelector("rect")?.setAttribute("stroke-width", node.dataset.ip === selectedIp ? "2" : "");
    }
}

export default module;