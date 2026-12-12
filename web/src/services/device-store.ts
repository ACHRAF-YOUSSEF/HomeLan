import type {
    ConnectionStatus,
    DeviceCategory,
    DeviceOverlay,
    DeviceRecord,
    InternetAccessState,
    ScanMergeReport,
    ScanSource,
    ScannedDevice,
} from "../shared/types";
import type { DeviceRepo, ScanRepo } from "../db/repos";
import { isLocallyAdministered, lookupVendor } from "./oui";

/** Mirrors the Rust CLI's history cap so both stores age out alike. */
const MAX_STORED_SCANS = 100;

/**
 * Durable backing for the registry. When present, every mutation writes
 * through to SQLite (the authoritative store) in addition to the in-memory
 * merge engine; when absent the store is purely in-memory (unit tests,
 * embedded use).
 */
export interface DevicePersistence {
    devices: DeviceRepo;
    scans: ScanRepo;
}

/** Compares two dotted IPv4 strings octet by octet. */
function compareIps(a: string, b: string): number {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    for (let i = 0; i < 4; i++) {
        if (pa[i] !== pb[i]) return pa[i] - pb[i];
    }
    return 0;
}

/**
 * In-memory device registry merged from every scan the platform performs.
 *
 * Semantics:
 * - `reachable` means "responded to the most recent discovery sweep" — the
 *   only evidence this system has. A device missing from one sweep is marked
 *   offline but never deleted; absence from a single scan is weak evidence.
 * - Scans of *different* subnets never mark other subnets' devices offline,
 *   because they were simply not in scope for that sweep.
 *
 * Persistence is optional and strictly write-through: the merge engine stays
 * the read path (fast, in one place), and SQLite mirrors every write so the
 * registry survives restarts. Hydration seeds the engine from the database
 * at construction; nothing here ever reads lazily.
 */
export class DeviceStore {
    private readonly devices = new Map<string, DeviceRecord>();
    private readonly overlays: Map<string, DeviceOverlay>;
    private readonly persistence: DevicePersistence | null;

    constructor(overlays?: ReadonlyMap<string, DeviceOverlay>, persistence?: DevicePersistence) {
        this.overlays = new Map(overlays ?? []);
        this.persistence = persistence ?? null;
        if (this.persistence) {
            for (const record of this.persistence.devices.all()) {
                this.devices.set(record.ip, record);
            }
        }
    }

    /** Merges one discovery sweep; returns the diff that drives live events. */
    applyScan(subnet: string, scannedAt: string, scanned: ScannedDevice[], source: ScanSource = "cli"): ScanMergeReport {
        const seenThisSweep = new Set<string>();
        const report: ScanMergeReport = {
            subnet,
            scannedAt,
            total: scanned.length,
            added: [],
            newlyReachable: [],
            wentOffline: [],
            changedFields: [],
        };

        for (const device of scanned) {
            seenThisSweep.add(device.ip);
            const existing = this.devices.get(device.ip);

            if (!existing) {
                const record: DeviceRecord = {
                    ip: device.ip,
                    hostname: device.hostname ?? null,
                    mac: device.mac ?? null,
                    // Engine-resolved vendor wins; the TS table is the fallback
                    // for observations that arrived without one.
                    vendor: device.vendor ?? lookupVendor(device.mac),
                    macLocal: device.mac ? isLocallyAdministered(device.mac) : undefined,
                    name: null,
                    category: "unknown",
                    trusted: false,
                    firstSeen: scannedAt,
                    lastSeen: scannedAt,
                    reachable: true,
                    connectionStatus: "online",
                    internetAccess: "unknown",
                    blockReason: null,
                    openPorts: null,
                    lastScanSubnet: subnet,
                };
                this.applyOverlay(record);
                this.devices.set(device.ip, record);
                this.persistence?.devices.insert(record);
                report.added.push({ ip: device.ip, hostname: device.hostname ?? null, mac: device.mac ?? null });
                report.newlyReachable.push(device.ip);
                continue;
            }

            // Existing device: refresh observed fields and detect changes.
            const changed: string[] = [];
            if (device.hostname !== undefined && existing.hostname !== device.hostname) {
                existing.hostname = device.hostname;
                changed.push("hostname");
            }
            if (device.mac !== undefined && existing.mac !== device.mac) {
                existing.mac = device.mac;
                existing.vendor = device.vendor ?? lookupVendor(device.mac);
                existing.macLocal = isLocallyAdministered(device.mac);
                changed.push("mac");
            }
            if (!existing.reachable) {
                existing.reachable = true;
                changed.push("reachability");
                report.newlyReachable.push(existing.ip);
            }
            existing.lastSeen = scannedAt;
            existing.connectionStatus = statusFor(existing);
            existing.lastScanSubnet = subnet;
            this.persistence?.devices.updateFromScan(existing, subnet);
            if (changed.length > 0) {
                report.changedFields.push(`${existing.ip}:${changed.join(",")}`);
            }
        }

        // Devices in-scope this sweep but absent are offline. Out-of-scope
        // devices keep their previous state untouched (see class docstring).
        for (const device of this.devices.values()) {
            if (device.lastScanSubnet === subnet && !seenThisSweep.has(device.ip) && device.reachable) {
                device.reachable = false;
                device.connectionStatus = "offline";
                report.wentOffline.push(device.ip);
            }
        }

        // Write-through: record the sweep itself (with its device evidence)
        // and mirror the offline marking, so a restart hydrates the same
        // registry the engine just computed. Pruned to the CLI's cap so both
        // stores age out alike.
        if (this.persistence) {
            this.persistence.scans.record(subnet, scannedAt, scanned, source);
            this.persistence.scans.prune(MAX_STORED_SCANS);
            this.persistence.devices.markAbsentOffline(subnet, [...seenThisSweep]);
        }

        return report;
    }

    /** Updates admin-managed metadata on a known device. */
    applyOverlay(record: DeviceRecord): void {
        const overlay = this.overlays.get(record.ip);
        if (!overlay) return;
        if (overlay.name !== undefined) record.name = overlay.name;
        if (overlay.category !== undefined) record.category = overlay.category;
        if (overlay.trusted !== undefined) record.trusted = overlay.trusted;
    }

    /** Updates admin-managed metadata on a known device; `null` clears a field. */
    setOverlay(ip: string, patch: { name?: string | null; category?: DeviceCategory; trusted?: boolean }): void {
        const current = this.overlays.get(ip) ?? {};
        const merged: DeviceOverlay = { ...current };
        if (patch.name !== undefined) {
            if (patch.name === null || patch.name.trim() === "") delete merged.name;
            else merged.name = patch.name.trim().slice(0, 64);
        }
        if (patch.category !== undefined) merged.category = patch.category;
        if (patch.trusted !== undefined) merged.trusted = patch.trusted;
        this.overlays.set(ip, merged);

        const record = this.devices.get(ip);
        if (!record) return;
        // Reflect the change immediately for devices already in the registry.
        if (patch.name !== undefined) record.name = merged.name ?? null;
        if (patch.category !== undefined) record.category = patch.category;
        if (patch.trusted !== undefined) record.trusted = patch.trusted;
        // Write-through: the devices table is the authoritative copy. (An
        // overlay for an IP with no row is a no-op here; it will be applied
        // when the device is first seen and inserted.)
        this.persistence?.devices.setAdminFields(ip, patch);
    }

    getOverlayMap(): ReadonlyMap<string, DeviceOverlay> {
        return this.overlays;
    }

    /**
     * Merges clients reported by the connected router into the registry.
     * Semantics differ from {@link applyScan} on purpose: router data is an
     * observation of the management plane, not a subnet sweep — it can add
     * devices and enrich known ones (missing MAC/hostname), fill in vendor,
     * but it never marks anything offline, because absence from one router
     * listing is weak evidence. Returns counts for audit/logging.
     */
    mergeRouterClients(rows: Array<{ ip?: string | null; mac?: string | null; name?: string | null }>): { added: number; enriched: number } {
        const seenAt = new Date().toISOString();
        let added = 0;
        let enriched = 0;

        for (const row of rows) {
            if (!row.ip && !row.mac) continue;
            const key = row.ip ?? row.mac!;
            const existing = row.ip ? this.devices.get(row.ip) : undefined;

            if (!existing) {
                // Create a minimal record keyed by MAC when the router gave no IP.
                if (!row.ip) continue; // IP is our stable identity key; skip otherwise
                const record: DeviceRecord = {
                    ip: row.ip,
                    hostname: row.name ?? null,
                    mac: row.mac ? row.mac.toUpperCase() : null,
                    vendor: lookupVendor(row.mac),
                    macLocal: row.mac ? isLocallyAdministered(row.mac) : undefined,
                    name: null,
                    category: "unknown",
                    trusted: false,
                    firstSeen: seenAt,
                    lastSeen: seenAt,
                    reachable: true,
                    connectionStatus: "online",
                    internetAccess: "unknown",
                    blockReason: null,
                    openPorts: null,
                    // Router-reported devices are not part of any sweep scope;
                    // leaving lastScanSubnet null keeps offline marking honest.
                    lastScanSubnet: null,
                };
                this.applyOverlay(record);
                this.devices.set(record.ip, record);
                this.persistence?.devices.insert(record);
                added += 1;
                continue;
            }

            // Enrich known device without touching reachability evidence.
            let changed = false;
            const observed: { hostname?: string; mac?: string; vendor?: string; macLocal?: boolean } = {};
            if (!existing.mac && row.mac) {
                existing.mac = row.mac.toUpperCase();
                existing.vendor = lookupVendor(existing.mac);
                existing.macLocal = isLocallyAdministered(existing.mac);
                observed.mac = existing.mac;
                observed.vendor = existing.vendor ?? undefined;
                observed.macLocal = existing.macLocal;
                changed = true;
            }
            if (!existing.hostname && row.name) {
                existing.hostname = row.name;
                observed.hostname = row.name;
                changed = true;
            }
            if (changed) {
                enriched += 1;
                // Fill-only write-through: fields the registry already knows
                // are never overwritten, matching the in-memory semantics.
                this.persistence?.devices.enrichFromRouter(existing.ip, observed);
            }
        }

        return { added, enriched };
    }

    /** Reflects router-reported internet-access state for a known device. */
    setInternetAccess(ip: string, state: InternetAccessState, reason?: string | null): boolean {
        const record = this.devices.get(ip);
        if (!record) return false;
        record.internetAccess = state;
        record.blockReason = reason ?? null;
        this.persistence?.devices.setInternetAccess(ip, state, reason ?? null);
        return true;
    }

    setOpenPorts(ip: string, ports: number[]): boolean {
        const record = this.devices.get(ip);
        if (!record) return false;
        record.openPorts = ports;
        this.persistence?.devices.setOpenPorts(ip, ports);
        return true;
    }

    get(ip: string): DeviceRecord | undefined {
        return this.devices.get(ip);
    }

    has(ip: string): boolean {
        return this.devices.has(ip);
    }

    list(): DeviceRecord[] {
        return [...this.devices.values()].sort((a, b) => compareIps(a.ip, b.ip));
    }

    countReachable(): number {
        return [...this.devices.values()].filter((d) => d.reachable).length;
    }
}

function statusFor(record: DeviceRecord): ConnectionStatus {
    if (record.reachable) return "online";
    // A device that has never been seen since its creation is offline too.
    return "offline";
}