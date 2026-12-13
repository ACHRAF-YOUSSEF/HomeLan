import type { DeviceRecord, OfficeResource } from "./types";

/**
 * Office service preset (Phase 6, commit AB): the curated port list the
 * office probe scans, plus the port → service knowledge that turns open
 * ports into *suggestions*.
 *
 * The honesty contract (audit §14.8): an open port is evidence that
 * *something* listens there, never proof of what. A device with 631 open is
 * *suggested* to be a printer — it is never auto-categorized as one. The
 * preset stays well under the engine's 64-port scan cap so a single probe
 * fits one engine call per host.
 */

/** Ports the office probe checks, one engine `ports()` call per host. */
export const OFFICE_PORT_PRESET: readonly number[] = [
    22, // SSH — remote shell
    139, // NetBIOS-SSN — SMB over NetBIOS
    445, // SMB — file sharing
    515, // LPD — legacy printer daemon
    631, // IPP/CUPS — internet printing
    3389, // RDP — Windows remote desktop
    5900, // VNC — remote desktop
    6379, // Redis — in-memory data store
    3306, // MySQL
    5432, // PostgreSQL
    1433, // MS SQL Server
    27017, // MongoDB
    9100, // printer raw (JetDirect)
];

/** What one open port suggests — a hint for the operator, never a label. */
export interface OfficeServiceHint {
    port: number;
    /** What the port is known for (IANA registry knowledge). */
    service: string;
    /** What the device might be, given this port — evidence-backed guess. */
    suggestion: string;
}

const HINTS: Record<number, { service: string; suggestion: string }> = {
    22: { service: "SSH", suggestion: "remote shell access" },
    139: { service: "NetBIOS", suggestion: "file sharing (SMB over NetBIOS)" },
    445: { service: "SMB", suggestion: "file sharing" },
    515: { service: "LPD", suggestion: "printer" },
    631: { service: "IPP", suggestion: "printer" },
    3389: { service: "RDP", suggestion: "remote desktop host" },
    5900: { service: "VNC", suggestion: "remote desktop host" },
    6379: { service: "Redis", suggestion: "data store (cache)" },
    3306: { service: "MySQL", suggestion: "database server" },
    5432: { service: "PostgreSQL", suggestion: "database server" },
    1433: { service: "MSSQL", suggestion: "database server" },
    27017: { service: "MongoDB", suggestion: "database server" },
    9100: { service: "printer raw", suggestion: "printer" },
};

/** Per-port hints for the office-relevant open ports, ascending by port. */
export function officeHintsFor(openPorts: number[]): OfficeServiceHint[] {
    const unique = Array.from(new Set(openPorts)).filter((port) => port in HINTS);
    return unique.sort((a, b) => a - b).map((port) => ({ port, ...HINTS[port] }));
}

/** One aggregated role suggestion: a role, and the ports that evidence it. */
export interface OfficeRoleSuggestion {
    suggestion: string;
    evidencePorts: number[];
}

/**
 * Aggregates open ports into role suggestions. A device may match several
 * roles (a server can be an SSH host *and* a database); every match is
 * returned with its evidence, ordered by strength of evidence (most open
 * ports first). Suggestions never overwrite a device's category.
 */
export function officeRolesFor(openPorts: number[]): OfficeRoleSuggestion[] {
    const groups: Array<{ suggestion: string; ports: number[] }> = [
        { suggestion: "printer", ports: [515, 631, 9100] },
        { suggestion: "file server / NAS", ports: [139, 445] },
        { suggestion: "remote desktop host", ports: [3389, 5900] },
        { suggestion: "database / data store", ports: [1433, 3306, 5432, 27017, 6379] },
        { suggestion: "SSH host", ports: [22] },
    ];
    const matches: OfficeRoleSuggestion[] = [];
    for (const group of groups) {
        const evidencePorts = group.ports.filter((port) => openPorts.includes(port));
        if (evidencePorts.length > 0) matches.push({ suggestion: group.suggestion, evidencePorts });
    }
    return matches.sort((a, b) => b.evidencePorts.length - a.evidencePorts.length);
}

/** Compares two dotted IPv4 strings octet by octet (stable display order). */
function compareIpv4(a: string, b: string): number {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    for (let i = 0; i < 4; i++) {
        const oa = pa[i] ?? 0;
        const ob = pb[i] ?? 0;
        if (oa !== ob) return oa - ob;
    }
    return 0;
}

/**
 * Derives the office resource list (commit AC) from the device registry:
 * every device with at least one open preset port becomes a resource
 * carrying its evidence-backed suggestions. Pure function — the route
 * feeds it the store's devices, tests feed it fixtures. Devices without
 * office ports are not resources; their other open ports are none of this
 * view's business.
 */
export function deriveOfficeResources(devices: readonly DeviceRecord[]): OfficeResource[] {
    const preset = new Set(OFFICE_PORT_PRESET);
    const resources: OfficeResource[] = [];
    for (const device of devices) {
        const officePorts = (device.openPorts ?? []).filter((port) => preset.has(port)).sort((a, b) => a - b);
        if (officePorts.length === 0) continue;
        resources.push({
            ip: device.ip,
            hostname: device.hostname ?? null,
            name: device.name ?? null,
            category: device.category,
            trusted: device.trusted,
            roles: officeRolesFor(officePorts),
            hints: officeHintsFor(officePorts),
            officePorts,
            lastSeen: device.lastSeen,
        });
    }
    // Strongest office evidence first, then IPv4 order for stability.
    return resources.sort((a, b) => b.roles.length - a.roles.length || compareIpv4(a.ip, b.ip));
}