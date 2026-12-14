import type {
    AlertRecord,
    ConnectionStatus,
    DeviceCategory,
    DeviceEvent,
    DeviceEventKind,
    DeviceIdentityDetail,
    DeviceIdentityObservation,
    DeviceOverlay,
    DeviceRecord,
    InternetAccessState,
    ObservationSource,
    ScanMergeReport,
    ScanSource,
    ScannedDevice,
} from "../shared/types";
import type { AlertRepo, DeviceEventRepo, DeviceRepo, IdentityRepo, ScanRepo } from "../db/repos";
import { nowIso } from "../db/index";
import { isLocallyAdministered, lookupVendor } from "./oui";

/** Mirrors the Rust CLI's history cap so both stores age out alike. */
const MAX_STORED_SCANS = 100;

/**
 * Durable backing for the registry. When present, every mutation writes
 * through to SQLite (the authoritative store) in addition to the in-memory
 * merge engine; when absent the store is purely in-memory (unit tests,
 * embedded use). The identity/event repos are optional so older callers
 * keep working; the resolver simply skips durable bookkeeping without them.
 */
export interface DevicePersistence {
    devices: DeviceRepo;
    scans: ScanRepo;
    identities?: IdentityRepo;
    events?: DeviceEventRepo;
    /** Lightweight unknown-device alerts (commit M); optional like the rest. */
    alerts?: AlertRepo;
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
            alerts: [],
        };

        // MACs seen so far this sweep (normalized upper-case -> IP). Used to
        // detect the same MAC appearing at two addresses in one sweep.
        const macSeenAt = new Map<string, string>();
        // IPs a device was re-pointed away from this sweep, so a later entry
        // for the origin IP is recognized as the same move, not a new device.
        const movedFromThisSweep = new Set<string>();

        for (const device of scanned) {
            seenThisSweep.add(device.ip);
            let existing = this.devices.get(device.ip);
            const normMac = device.mac ? device.mac.toUpperCase() : null;

            // --- Identity resolution (commit J) --------------------------------
            // The UUID is the permanent identity; IP/MAC/hostname are
            // observations. Rules, deliberately conservative:
            //  * a universally-administered MAC already belonging to a known
            //    device, seen at a new IP, means that device moved (DHCP):
            //    re-point its row instead of creating a duplicate — its name,
            //    category, trust, and group memberships survive the move;
            //  * a locally-administered (randomized) MAC never justifies a
            //    move or a merge on its own — it flags ambiguity instead;
            //  * the same MAC observed at two IPs in one sweep is a
            //    collision: flag both rows, merge nothing;
            //  * no MAC means no cross-IP claims ever — an IP alone is weak.
            let moveFrom: DeviceRecord | undefined;
            let ambiguityPeer: DeviceRecord | undefined;
            let ambiguityReason = "";
            if (normMac !== null) {
                const seenAt = macSeenAt.get(normMac);
                const owner = this.findDeviceByMac(normMac);
                if (seenAt !== undefined && seenAt !== device.ip) {
                    ambiguityReason = "mac_observed_at_two_ips_in_one_sweep";
                    ambiguityPeer = this.devices.get(seenAt);
                } else if (owner !== undefined && owner.ip !== device.ip) {
                    if (isLocallyAdministered(normMac)) {
                        ambiguityReason = "locally_administered_mac_collision";
                        ambiguityPeer = owner;
                    } else if (!existing) {
                        moveFrom = owner;
                    } else {
                        ambiguityReason = "mac_claimed_by_two_devices";
                        ambiguityPeer = owner;
                    }
                }
                macSeenAt.set(normMac, device.ip);
            }

            if (!existing && moveFrom) {
                // Known device moved: re-point its row at the new IP. The UUID
                // (and everything keyed off it) is untouched.
                const fromIp = moveFrom.ip;
                this.devices.delete(fromIp);
                moveFrom.ip = device.ip;
                this.devices.set(device.ip, moveFrom);
                this.persistence?.devices.moveIp(fromIp, device.ip);
                this.recordEvent(moveFrom, "ip_changed", { from: fromIp, to: device.ip, mac: device.mac ?? null }, scannedAt);
                movedFromThisSweep.add(fromIp);
                report.changedFields.push(`${fromIp}->${device.ip}:ip_moved`);
                existing = moveFrom; // fall through to the refresh below
            }

            if (!existing) {
                if (movedFromThisSweep.has(device.ip)) {
                    // This IP is where a device re-pointed earlier this sweep
                    // used to live — the sweep re-observed the move's origin.
                    // Nothing to register; creating a row here would duplicate
                    // the device we just moved.
                    continue;
                }

                // A durable row can exist without being in the in-memory map:
                // group memberships added after boot create never-scanned
                // placeholders directly in SQLite (ensurePlaceholderDevice
                // writes behind the store's back). Adopt that row instead of
                // inserting a second one for the same IP — the insert would
                // collide with devices.ip's UNIQUE constraint. The UUID and
                // operator-declared fields survive; the sweep merely confirms
                // what the operator already referenced.
                const durable = this.persistence?.devices.get(device.ip);
                if (durable) {
                    if (device.hostname !== undefined && durable.hostname !== device.hostname) {
                        durable.hostname = device.hostname;
                    }
                    if (device.mac) {
                        durable.mac = device.mac;
                        durable.vendor = device.vendor ?? lookupVendor(device.mac);
                        durable.macLocal = isLocallyAdministered(device.mac);
                    }
                    durable.reachable = true;
                    durable.connectionStatus = "online";
                    if (!durable.firstSeen) durable.firstSeen = scannedAt; // the sweep is the first sighting
                    durable.lastSeen = scannedAt;
                    durable.lastScanSubnet = subnet;
                    this.devices.set(durable.ip, durable);
                    this.persistence?.devices.updateFromScan(durable, subnet);
                    this.registerIdentities(durable, scannedAt, "scan");
                    report.changedFields.push(`${durable.ip}:placeholder_adopted`);
                    report.newlyReachable.push(durable.ip);
                    const raised = this.raiseUnknownAlertIfUnclassified(durable, scannedAt);
                    if (raised) report.alerts.push(raised);
                    continue;
                }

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
                if (this.persistence) record.id = this.persistence.devices.insert(record);
                this.devices.set(device.ip, record);
                this.registerIdentities(record, scannedAt, "scan");
                if (ambiguityPeer) this.flagAmbiguity(record, ambiguityPeer, ambiguityReason, normMac, scannedAt);
                report.added.push({ ip: device.ip, hostname: device.hostname ?? null, mac: device.mac ?? null });
                report.newlyReachable.push(device.ip);
                const raised = this.raiseUnknownAlertIfUnclassified(record, scannedAt);
                if (raised) report.alerts.push(raised);
                continue;
            }

            // Existing device: refresh observed fields and detect changes.
            const changed: string[] = [];
            const prevHostname = existing.hostname;
            const prevMac = existing.mac;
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
            // Identity observations: first sightings are not "changes", only
            // replacements of known values are.
            if (changed.includes("hostname") && prevHostname) {
                this.recordEvent(existing, "hostname_changed", { ip: existing.ip, from: prevHostname, to: existing.hostname }, scannedAt);
            }
            if (changed.includes("mac") && prevMac) {
                this.recordEvent(existing, "mac_changed", { ip: existing.ip, from: prevMac, to: existing.mac }, scannedAt);
            }
            this.registerIdentities(existing, scannedAt, "scan");
            if (ambiguityPeer) this.flagAmbiguity(existing, ambiguityPeer, ambiguityReason, normMac, scannedAt);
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

    /** Case-insensitive MAC lookup across the in-memory registry. */
    private findDeviceByMac(mac: string): DeviceRecord | undefined {
        for (const record of this.devices.values()) {
            if (record.mac && record.mac.toUpperCase() === mac) return record;
        }
        return undefined;
    }

    /** The permanent UUID for a record, when durable backing exists. */
    private deviceIdOf(record: DeviceRecord): string | undefined {
        return this.persistence?.devices.idForIp(record.ip);
    }

    /**
     * Records the IP/MAC/hostname observations of a settled record. Every
     * re-observation only refreshes last_seen; the history lives in
     * device_identities, never by overwriting the device row.
     */
    private registerIdentities(record: DeviceRecord, at: string, source: ObservationSource): void {
        const identities = this.persistence?.identities;
        const deviceId = this.deviceIdOf(record);
        if (!identities || !deviceId) return;
        identities.observe(deviceId, "ip", record.ip, at, source);
        if (record.mac) identities.observe(deviceId, "mac", record.mac, at, source);
        if (record.hostname) identities.observe(deviceId, "hostname", record.hostname, at, source);
    }

    /** Appends one entry to the identity change log (durable only). */
    private recordEvent(record: DeviceRecord, kind: DeviceEventKind, evidence: Record<string, unknown>, at: string): void {
        const events = this.persistence?.events;
        const deviceId = this.deviceIdOf(record);
        if (!events || !deviceId) return;
        events.append(deviceId, kind, evidence, at);
    }

    /**
     * Raises the ambiguity flag on two rows that contest the same MAC. A flag,
     * never a verdict: neither row merges, moves, or deletes because of it,
     * and nothing auto-clears — an operator resolves it deliberately.
     */
    private flagAmbiguity(a: DeviceRecord, b: DeviceRecord, reason: string, mac: string | null, at: string): void {
        for (const record of [a, b]) {
            record.identityAmbiguous = true;
            this.persistence?.devices.setAmbiguity(record.ip, true);
        }
        const evidence = { mac, reason };
        this.recordEvent(a, "ambiguity_detected", { ...evidence, peerIp: b.ip }, at);
        this.recordEvent(b, "ambiguity_detected", { ...evidence, peerIp: a.ip }, at);
    }

    /**
     * Lightweight unknown-device alert (commit M): when a device enters the
     * registry through discovery and carries neither a category nor a trust
     * assignment, surface it once. Router-sourced additions
     * (mergeRouterClients) deliberately never raise — the operator asked for
     * that listing explicitly. Dismissal is sticky: raising for a device that
     * already has an alert (open or dismissed) is a no-op.
     */
    private raiseUnknownAlertIfUnclassified(record: DeviceRecord, at: string): AlertRecord | null {
        const alerts = this.persistence?.alerts;
        if (!alerts || record.category !== "unknown" || record.trusted) return null;
        const deviceId = this.deviceIdOf(record);
        if (!deviceId) return null;
        return alerts.raiseUnknownDevice(deviceId, unknownDeviceMessage(record), at);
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

        // Lightweight unknown-device alerts (commit M): once the device
        // carries a category or a trust assignment, its open alert (if any)
        // is dismissed. Overlay edits only ever dismiss — raising happens
        // solely on genuine discovery (applyScan) — so an edit can never
        // re-open an alert the operator already dismissed.
        const alerts = this.persistence?.alerts;
        if (alerts && !(record.category === "unknown" && !record.trusted)) {
            const deviceId = this.deviceIdOf(record);
            if (deviceId) alerts.dismissOpenForDevice(deviceId, nowIso());
        }
    }

    getOverlayMap(): ReadonlyMap<string, DeviceOverlay> {
        return this.overlays;
    }

    /**
     * Everything the dashboard knows about one device's identity (commit N):
     * the current record, its permanent UUID, the observation log
     * (device_identities), and the append-only mutation history
     * (device_events). Null for unknown IPs. Without durable backing there
     * is no UUID and no history — an honest empty answer, not an error.
     */
    identityDetail(ip: string): DeviceIdentityDetail | null {
        const record = this.devices.get(ip);
        if (!record) return null;
        const deviceId = this.deviceIdOf(record) ?? null;
        const identities: DeviceIdentityObservation[] = deviceId
            ? this.persistence?.identities?.listForDevice(deviceId) ?? []
            : [];
        const events: DeviceEvent[] = deviceId
            ? (this.persistence?.events?.listForDevice(deviceId) ?? []).map((entry) => ({ ...entry, deviceId }))
            : [];
        return { device: record, deviceId, identities, events };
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
                // Weak evidence never duplicates a known identity: if this MAC
                // already belongs to a registered device at another IP, the
                // router listing is stale — or the device moved and a sweep
                // hasn't confirmed it yet. Skip; the next sweep resolves moves
                // authoritatively.
                if (row.mac && this.findDeviceByMac(row.mac.toUpperCase())) continue;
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
                if (this.persistence) record.id = this.persistence.devices.insert(record);
                this.devices.set(record.ip, record);
                this.registerIdentities(record, seenAt, "router");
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
                // Router-sourced observations are recorded as such — the
                // identity log never blurs where evidence came from.
                this.registerIdentities(existing, seenAt, "router");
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

    /**
     * Guarantees a device row for this IP, creating an honest placeholder
     * (never seen, no evidence) when none exists — used by the office probe
     * for explicitly declared hosts, so operator intent is never dropped.
     * Returns null only when the device is unknown and no persistence is
     * attached (in-memory-only stores cannot mint rows).
     */
    ensureDevice(ip: string): DeviceRecord | null {
        const existing = this.devices.get(ip);
        if (existing) return existing;
        if (!this.persistence) return null;
        this.persistence.devices.ensurePlaceholder(ip);
        const record = this.persistence.devices.get(ip);
        if (record) this.devices.set(ip, record);
        return record ?? null;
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

/**
 * Human-readable evidence snapshot for an unknown-device alert, taken when
 * the alert is raised. The message freezes what discovery saw at that
 * moment; the IP users are shown is resolved live from the device row, so
 * a DHCP move never leaves an alert pointing at a stale address.
 */
function unknownDeviceMessage(record: DeviceRecord): string {
    const parts = [record.ip];
    if (record.hostname) parts.push(`hostname "${record.hostname.slice(0, 64)}"`);
    if (record.mac) parts.push(`MAC ${record.mac}`);
    return `Discovered ${parts.join(", ")} — no category or trust assignment yet`;
}
