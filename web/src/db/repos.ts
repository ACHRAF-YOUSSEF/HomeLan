import type { Database } from "bun:sqlite";
export type { DeviceEventKind, IdentityKind, ObservationSource };

import type {
  AlertRecord,
  AuditEntry,
  ConnectionStatus,
  DeviceCategory,
  DeviceEventKind,
  DeviceGroup,
  DeviceRecord,
  HistoryScan,
  IdentityKind,
  InternetAccessState,
  ObservationSource,
  ScanSource,
  ScannedDevice,
  ServiceSeed,
} from "../shared/types";
import { nowIso } from "./index";

// ---------------------------------------------------------------------------
// Row mapping helpers
// ---------------------------------------------------------------------------

interface DeviceRow {
  id: string;
  ip: string;
  hostname: string | null;
  mac: string | null;
  vendor: string | null;
  mac_local: number;
  identity_ambiguous: number;
  name: string | null;
  category: string;
  trusted: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  reachable: number;
  connection_status: string;
  internet_access: string;
  block_reason: string | null;
  open_ports: string | null;
  last_scan_subnet: string | null;
}

function rowToDevice(row: DeviceRow): DeviceRecord {
  return {
    ip: row.ip,
    hostname: row.hostname,
    mac: row.mac,
    vendor: row.vendor,
    // The LAA bit is a property of the MAC string itself: with a MAC present
    // the value is always meaningful; without one the field makes no claim.
    macLocal: row.mac ? row.mac_local === 1 : undefined,
    identityAmbiguous: row.identity_ambiguous === 1,
    name: row.name,
    category: row.category as DeviceCategory,
    trusted: row.trusted === 1,
    // A row can exist without scan evidence yet (overlay-only import); the
    // wire type predates nullable timestamps, so unknown maps to "".
    firstSeen: row.first_seen_at ?? "",
    lastSeen: row.last_seen_at ?? "",
    reachable: row.reachable === 1,
    connectionStatus: row.connection_status as ConnectionStatus,
    internetAccess: row.internet_access as InternetAccessState,
    blockReason: row.block_reason,
    openPorts: row.open_ports ? (JSON.parse(row.open_ports) as number[]) : null,
    lastScanSubnet: row.last_scan_subnet,
  };
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

/**
 * Persistence for the device registry. {@link DeviceStore} keeps the merge
 * engine in memory; this repository is the durable store it writes through
 * and hydrates from. Writes are deliberately granular (scan evidence vs.
 * admin fields vs. control fields) so no code path can accidentally clobber
 * another path's columns.
 */
export class DeviceRepo {
  constructor(private readonly db: Database) {}

  /** Hydration: every known device, oldest first (callers re-sort as needed). */
  all(): DeviceRecord[] {
    const rows = this.db.query(`SELECT * FROM devices ORDER BY ip`).all() as DeviceRow[];
    return rows.map(rowToDevice);
  }

  get(ip: string): DeviceRecord | undefined {
    const row = this.db.query("SELECT * FROM devices WHERE ip = ?").get(ip) as DeviceRow | null;
    return row ? rowToDevice(row) : undefined;
  }

  /** Inserts a brand-new device row (first scan sighting or overlay import). */
  insert(record: DeviceRecord): void {
    this.db
      .query(
        `INSERT INTO devices (id, ip, hostname, mac, vendor, mac_local, name, category, trusted,
           first_seen_at, last_seen_at, reachable, connection_status, internet_access,
           block_reason, open_ports, last_scan_subnet)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        crypto.randomUUID(),
        record.ip,
        record.hostname ?? null,
        record.mac ?? null,
        record.vendor ?? null,
        record.mac ? (record.macLocal === true ? 1 : 0) : 0,
        record.name ?? null,
        record.category,
        record.trusted ? 1 : 0,
        record.firstSeen || null,
        record.lastSeen || null,
        record.reachable ? 1 : 0,
        record.connectionStatus,
        record.internetAccess,
        record.blockReason ?? null,
        record.openPorts ? JSON.stringify(record.openPorts) : null,
        record.lastScanSubnet ?? null,
      );
  }

  /**
   * Updates only the scan-observed columns. Admin fields (name/category/
   * trusted), control fields (internet_access/block_reason) and openPorts
   * are never touched here — scan merges must not clobber operator input.
   */
  updateFromScan(record: DeviceRecord, subnet: string): void {
    this.db
      .query(
        `UPDATE devices SET hostname = ?, mac = ?, vendor = ?, mac_local = ?,
           first_seen_at = COALESCE(first_seen_at, ?), last_seen_at = ?, reachable = 1,
           connection_status = ?, last_scan_subnet = ?
         WHERE ip = ?`,
      )
      .run(
        record.hostname ?? null,
        record.mac ?? null,
        record.vendor ?? null,
        record.mac ? (record.macLocal === true ? 1 : 0) : 0,
        record.firstSeen || nowIso(),
        record.lastSeen,
        record.connectionStatus,
        subnet,
        record.ip,
      );
  }

  /** Marks devices that were in-scope for `subnet` this sweep but absent as offline. */
  markAbsentOffline(subnet: string, seenIps: readonly string[]): number {
    if (seenIps.length === 0) {
      return (
        this.db
          .query(
            `UPDATE devices SET reachable = 0, connection_status = 'offline'
             WHERE last_scan_subnet = ? AND reachable = 1`,
          )
          .run(subnet).changes
      );
    }
    const placeholders = seenIps.map(() => "?").join(", ");
    return this.db
      .query(
        `UPDATE devices SET reachable = 0, connection_status = 'offline'
         WHERE last_scan_subnet = ? AND reachable = 1 AND ip NOT IN (${placeholders})`,
      )
      .run(subnet, ...seenIps).changes;
  }

  /** Admin overlay edits; only defined fields are written. */
  setAdminFields(ip: string, patch: { name?: string | null; category?: DeviceCategory; trusted?: boolean }): void {
    const sets: string[] = [];
    const values: Array<string | number | null> = [];
    if (patch.name !== undefined) {
      sets.push("name = ?");
      values.push(patch.name === null || patch.name.trim() === "" ? null : patch.name.trim().slice(0, 64));
    }
    if (patch.category !== undefined) {
      sets.push("category = ?");
      values.push(patch.category);
    }
    if (patch.trusted !== undefined) {
      sets.push("trusted = ?");
      values.push(patch.trusted ? 1 : 0);
    }
    if (sets.length === 0) return;
    values.push(ip);
    this.db.query(`UPDATE devices SET ${sets.join(", ")} WHERE ip = ?`).run(...values);
  }

  setInternetAccess(ip: string, state: InternetAccessState, reason: string | null): boolean {
    const result = this.db
      .query("UPDATE devices SET internet_access = ?, block_reason = ? WHERE ip = ?")
      .run(state, reason, ip);
    return result.changes > 0;
  }

  setOpenPorts(ip: string, ports: number[]): boolean {
    const result = this.db
      .query("UPDATE devices SET open_ports = ? WHERE ip = ?")
      .run(JSON.stringify(ports), ip);
    return result.changes > 0;
  }

  /**
   * Fills in observation fields a router listing supplied but the scan never
   * saw. COALESCE keeps this fill-only: fields the registry already knows are
   * never overwritten, mirroring the in-memory enrichment semantics.
   *
   * `mac_local` follows the same rule: it is only written when this call is
   * the one filling in `mac` (the bit is a property of the MAC string, and a
   * MAC observed by a sweep already carries its correct value).
   */
  enrichFromRouter(
    ip: string,
    observed: { hostname?: string | null; mac?: string | null; vendor?: string | null; macLocal?: boolean | null },
  ): boolean {
    const macLocal = observed.macLocal === undefined || observed.macLocal === null ? null : observed.macLocal ? 1 : 0;
    const result = this.db
      .query(
        `UPDATE devices SET
           mac_local = CASE WHEN mac IS NULL AND ? IS NOT NULL THEN ? ELSE mac_local END,
           hostname = COALESCE(hostname, ?),
           mac = COALESCE(mac, ?),
           vendor = COALESCE(vendor, ?)
         WHERE ip = ?`,
      )
      .run(macLocal, macLocal, observed.hostname ?? null, observed.mac ?? null, observed.vendor ?? null, ip);
    return result.changes > 0;
  }

  /**
   * Re-points a device row at a new IPv4 address (DHCP move). The UUID,
   * overlay fields, and group memberships are untouched — that is the whole
   * point of the identity model. The old IP stays queryable through
   * device_identities / device_events history.
   */
  moveIp(fromIp: string, toIp: string): boolean {
    const result = this.db.query("UPDATE devices SET ip = ? WHERE ip = ?").run(toIp, fromIp);
    return result.changes > 0;
  }

  /** Raises or clears the ambiguity flag. A flag, never a verdict. */
  setAmbiguity(ip: string, ambiguous: boolean): boolean {
    const result = this.db.query("UPDATE devices SET identity_ambiguous = ? WHERE ip = ?").run(ambiguous ? 1 : 0, ip);
    return result.changes > 0;
  }

  /** The permanent UUID for an IP, or undefined when no row claims it. */
  idForIp(ip: string): string | undefined {
    const row = this.db.query("SELECT id FROM devices WHERE ip = ?").get(ip) as { id: string } | undefined;
    return row?.id;
  }
}

// ---------------------------------------------------------------------------
// Device identities (commit J): IP/MAC/hostname are observations of the
// permanent UUID identity, recorded here. Conflicting observations (the same
// MAC under two device rows) are legitimate data — (kind, value) is
// deliberately not unique — and are the signal the resolver raises the
// ambiguity flag on.
// ---------------------------------------------------------------------------

export class IdentityRepo {
  constructor(private readonly db: Database) {}

  /**
   * Records one observation for a device. Re-observing the same (device,
   * kind, value) only refreshes last_seen_at; a first observation stamps
   * first_seen_at with the same timestamp. Returns true when the row is new.
   */
  observe(deviceId: string, kind: IdentityKind, value: string, at: string, source: ObservationSource): boolean {
    const existing = this.db
      .query("SELECT id FROM device_identities WHERE device_id = ? AND kind = ? AND value = ?")
      .get(deviceId, kind, value) as { id: number } | null;
    if (existing) {
      this.db.query("UPDATE device_identities SET last_seen_at = ? WHERE id = ?").run(at, existing.id);
      return false;
    }
    this.db
      .query(
        "INSERT INTO device_identities (device_id, kind, value, first_seen_at, last_seen_at, observation_source) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(deviceId, kind, value, at, at, source);
    return true;
  }

  /** Resolves an observation to its device row id, or undefined when unknown. */
  deviceIdForValue(kind: IdentityKind, value: string): string | undefined {
    const row = this.db
      .query("SELECT device_id FROM device_identities WHERE kind = ? AND value = ? LIMIT 1")
      .get(kind, value) as { device_id: string } | null;
    return row?.device_id;
  }

  listForDevice(deviceId: string): Array<{ kind: IdentityKind; value: string; firstSeenAt: string | null; lastSeenAt: string | null; observationSource: ObservationSource }> {
    return (
      this.db
        .query("SELECT kind, value, first_seen_at, last_seen_at, observation_source FROM device_identities WHERE device_id = ? ORDER BY kind, value")
        .all(deviceId) as Array<{ kind: IdentityKind; value: string; first_seen_at: string | null; last_seen_at: string | null; observation_source: ObservationSource }>
    ).map((row) => ({ kind: row.kind, value: row.value, firstSeenAt: row.first_seen_at, lastSeenAt: row.last_seen_at, observationSource: row.observation_source }));
  }
}

// ---------------------------------------------------------------------------
// Device events (commit J): an append-only log of every identity mutation,
// each carrying its evidence so contested merges stay auditable.
// ---------------------------------------------------------------------------

export class DeviceEventRepo {
  constructor(private readonly db: Database) {}

  append(deviceId: string, kind: DeviceEventKind, evidence: Record<string, unknown>, at: string): void {
    this.db
      .query("INSERT INTO device_events (device_id, kind, evidence, at) VALUES (?, ?, ?, ?)")
      .run(deviceId, kind, JSON.stringify(evidence), at);
  }

  listForDevice(deviceId: string, limit = 50): Array<{ id: number; kind: DeviceEventKind; evidence: Record<string, unknown>; at: string }> {
    return (
      this.db
        .query("SELECT id, kind, evidence, at FROM device_events WHERE device_id = ? ORDER BY id DESC LIMIT ?")
        .all(deviceId, limit) as Array<{ id: number; kind: DeviceEventKind; evidence: string; at: string }>
    ).map((row) => ({ id: row.id, kind: row.kind, evidence: JSON.parse(row.evidence) as Record<string, unknown>, at: row.at }));
  }
}

/**
 * Creates a never-scanned placeholder device row so operator-declared
 * references (group memberships, imported overlays) never point at nothing.
 * The row honestly claims nothing: no MAC, no evidence, 'never_seen'.
 * Returns false when a row for the IP already exists.
 */
export function ensurePlaceholderDevice(db: Database, ip: string): boolean {
  const exists = db.query("SELECT 1 FROM devices WHERE ip = ?").get(ip) != null;
  if (exists) return false;
  db.query(
    `INSERT INTO devices (id, ip, hostname, mac, vendor, name, category, trusted,
       first_seen_at, last_seen_at, reachable, connection_status, internet_access,
       block_reason, open_ports, last_scan_subnet)
     VALUES (?, ?, NULL, NULL, NULL, NULL, 'unknown', 0, NULL, NULL, 0, 'never_seen', 'unknown', NULL, NULL, NULL)`,
  ).run(crypto.randomUUID(), ip);
  return true;
}

// ---------------------------------------------------------------------------
// Groups (Phase 2, commit J): memberships are stored by device UUID — the
// permanent identity — while the public surface (routes, API, UI) keeps
// speaking IPv4, which GroupRepo resolves at the boundary. A membership for
// an IP with no device row creates a never-scanned placeholder, matching the
// importer's "operator-declared data is never dropped" rule.
// ---------------------------------------------------------------------------

export class GroupRepo {
  constructor(private readonly db: Database) {}

  listGroups(): DeviceGroup[] {
    const groups = this.db.query("SELECT id, name FROM device_groups ORDER BY name").all() as Array<{
      id: string;
      name: string;
    }>;
    const members = this.db
      .query("SELECT m.group_id, d.ip FROM device_group_members m JOIN devices d ON d.id = m.device_id ORDER BY m.added_at")
      .all() as Array<{ group_id: string; ip: string }>;
    const byGroup = new Map<string, string[]>();
    for (const member of members) {
      const list = byGroup.get(member.group_id) ?? [];
      list.push(member.ip);
      byGroup.set(member.group_id, list);
    }
    return groups.map((group) => ({ id: group.id, name: group.name, memberIps: byGroup.get(group.id) ?? [] }));
  }

  createGroup(id: string, name: string): DeviceGroup {
    this.db.query("INSERT INTO device_groups (id, name) VALUES (?, ?)").run(id, name.trim().slice(0, 48));
    return { id, name: name.trim().slice(0, 48), memberIps: [] };
  }

  removeGroup(id: string): boolean {
    return this.db.query("DELETE FROM device_groups WHERE id = ?").run(id).changes > 0;
  }

  hasGroup(id: string): boolean {
    return this.db.query("SELECT 1 FROM device_groups WHERE id = ?").get(id) !== null;
  }

  /**
   * Additive-only: re-adding an existing member is not an error, just a
   * no-op. Stores the device UUID; the IP is resolved here so callers keep
   * speaking the natural key.
   */
  addMember(groupId: string, ip: string): boolean {
    ensurePlaceholderDevice(this.db, ip);
    const device = this.db.query("SELECT id FROM devices WHERE ip = ?").get(ip) as { id: string } | undefined;
    if (!device) return false; // unreachable: ensurePlaceholderDevice guarantees a row
    const result = this.db
      .query("INSERT OR IGNORE INTO device_group_members (group_id, device_id, added_at) VALUES (?, ?, ?)")
      .run(groupId, device.id, nowIso());
    return result.changes > 0;
  }

  removeMember(groupId: string, ip: string): boolean {
    return this.db
      .query("DELETE FROM device_group_members WHERE group_id = ? AND device_id = (SELECT id FROM devices WHERE ip = ?)")
      .run(groupId, ip).changes > 0;
  }
}

// ---------------------------------------------------------------------------
// Service seeds (commit L): well-known port → service-name pairs used to
// label open ports in the UI. Read-only reference data, seeded by migration
// 004 — labels only, never proof of what runs on a port.
// ---------------------------------------------------------------------------

export class ServiceSeedRepo {
  constructor(private readonly db: Database) {}

  list(): ServiceSeed[] {
    const rows = this.db
      .query("SELECT port, protocol, name, description FROM service_seeds ORDER BY port, protocol")
      .all() as Array<{ port: number; protocol: string; name: string; description: string }>;
    return rows.map((row) => ({
      port: row.port,
      protocol: row.protocol as ServiceSeed["protocol"],
      name: row.name,
      description: row.description,
    }));
  }
}

// ---------------------------------------------------------------------------
// Alerts (commit M, lightweight): one row per (kind, device), keyed by the
// device UUID so an alert survives a DHCP move. Raise-once semantics:
// INSERT OR IGNORE means re-discovery never duplicates — or re-opens — an
// alert an operator already dismissed. Phase 5 grows the full
// evidence/confidence/ack model; this stays deliberately small.
// ---------------------------------------------------------------------------

interface AlertRow {
  id: number;
  kind: string;
  device_id: string;
  device_ip: string;
  message: string;
  status: string;
  created_at: string;
  dismissed_at: string | null;
}

const ALERT_SELECT = `SELECT a.id, a.kind, a.device_id, d.ip AS device_ip, a.message, a.status,
       a.created_at, a.dismissed_at
FROM alerts a JOIN devices d ON d.id = a.device_id`;

function rowToAlert(row: AlertRow): AlertRecord {
  return {
    id: row.id,
    kind: row.kind as AlertRecord["kind"],
    deviceId: row.device_id,
    deviceIp: row.device_ip,
    message: row.message,
    status: row.status as AlertRecord["status"],
    createdAt: row.created_at,
    dismissedAt: row.dismissed_at,
  };
}

export class AlertRepo {
  constructor(private readonly db: Database) {}

  /**
   * Raises the unknown-device alert for `deviceId` if none exists yet.
   * Returns the new record, or null when an alert for that device already
   * exists — open (nothing to do) or dismissed (sticky by design). The
   * message is an evidence snapshot taken at raise time; the IP shown to
   * users is resolved live via the join, so moves never stale it.
   */
  raiseUnknownDevice(deviceId: string, message: string, at: string): AlertRecord | null {
    const result = this.db
      .query("INSERT OR IGNORE INTO alerts (kind, device_id, message, status, created_at) VALUES ('unknown_device', ?, ?, 'open', ?)")
      .run(deviceId, message, at);
    if (result.changes === 0) return null;
    return this.getByDeviceId(deviceId) ?? null;
  }

  /** The alert for a device, or undefined when it has none. */
  getByDeviceId(deviceId: string): AlertRecord | undefined {
    const row = this.db.query(`${ALERT_SELECT} WHERE a.device_id = ?`).get(deviceId) as AlertRow | null;
    return row ? rowToAlert(row) : undefined;
  }

  /** The alert by id, or undefined — used by the dismiss route's 404 check. */
  get(id: number): AlertRecord | undefined {
    const row = this.db.query(`${ALERT_SELECT} WHERE a.id = ?`).get(id) as AlertRow | null;
    return row ? rowToAlert(row) : undefined;
  }

  /** All alerts, open first (then newest), for the badge and the list view. */
  list(): AlertRecord[] {
    const rows = this.db
      .query(`${ALERT_SELECT} ORDER BY (a.status = 'open') DESC, a.created_at DESC, a.id DESC`)
      .all() as AlertRow[];
    return rows.map(rowToAlert);
  }

  countOpen(): number {
    const row = this.db.query("SELECT count(*) AS n FROM alerts WHERE status = 'open'").get() as { n: number };
    return row.n;
  }

  /**
   * Dismisses every OPEN alert for a device (called when the operator gives
   * the device a category or trust). Dismissed rows stay as history; only
   * open ones change. Returns how many were dismissed.
   */
  dismissOpenForDevice(deviceId: string, at: string): number {
    const result = this.db
      .query("UPDATE alerts SET status = 'dismissed', dismissed_at = ? WHERE device_id = ? AND status = 'open'")
      .run(at, deviceId);
    return result.changes;
  }

  /** Dismisses one alert by id; false when it does not exist. Idempotent:
   *  dismissing an already-dismissed alert is a no-op (still returns true
   *  only when this call actually changed the row). */
  dismissById(id: number, at: string): boolean {
    const result = this.db
      .query("UPDATE alerts SET status = 'dismissed', dismissed_at = ? WHERE id = ? AND status = 'open'")
      .run(at, id);
    return result.changes > 0;
  }
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

interface AuditRow {
  timestamp: string;
  actor: string;
  action: string;
  target: string | null;
  detail: string;
  result: string;
  error: string | null;
}

export class AuditRepo {
  constructor(private readonly db: Database) {}

  append(input: {
    actor: string;
    action: string;
    target?: { ip: string; name?: string } | null;
    detail: string;
    result: "ok" | "error";
    error?: string | null;
  }): AuditEntry {
    const entry: AuditEntry = {
      timestamp: nowIso(),
      actor: input.actor,
      action: input.action,
      target: input.target ?? null,
      detail: input.detail,
      result: input.result,
      error: input.error ?? null,
    };
    this.db
      .query("INSERT INTO audit_logs (timestamp, actor, action, target, detail, result, error) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(entry.timestamp, entry.actor, entry.action, entry.target ? JSON.stringify(entry.target) : null, entry.detail, entry.result, entry.error ?? null);
    return entry;
  }

  /** Newest entries first — the audit view contract. */
  readTail(limit = 200): AuditEntry[] {
    const rows = this.db
      .query("SELECT timestamp, actor, action, target, detail, result, error FROM audit_logs ORDER BY id DESC LIMIT ?")
      .all(limit) as AuditRow[];
    return rows.map((row) => ({
      timestamp: row.timestamp,
      actor: row.actor,
      action: row.action,
      target: row.target ? (JSON.parse(row.target) as AuditEntry["target"]) : null,
      detail: row.detail,
      result: row.result as "ok" | "error",
      error: row.error,
    }));
  }

  count(): number {
    const row = this.db.query("SELECT count(*) AS n FROM audit_logs").get() as { n: number };
    return row.n;
  }
}

// ---------------------------------------------------------------------------
// Scan history
// ---------------------------------------------------------------------------

export class ScanRepo {
  constructor(private readonly db: Database) {}

  /**
   * Records one sweep inside a transaction (scan row + its device evidence).
   * Returns the scan id. `source` says who performed it; the engine path is
   * the default once the dashboard stops spawning the CLI.
   */
  record(subnet: string, scannedAt: string, devices: ScannedDevice[], source: ScanSource): number {
    const insertScan = this.db.query("INSERT INTO scans (subnet, scanned_at, device_count, source) VALUES (?, ?, ?, ?)");
    const insertDevice = this.db.query("INSERT INTO scan_devices (scan_id, ip, hostname, mac) VALUES (?, ?, ?, ?)");
    const store = this.db.transaction((): number => {
      const scanId = Number(insertScan.run(subnet, scannedAt, devices.length, source).lastInsertRowid);
      for (const device of devices) {
        insertDevice.run(scanId, device.ip, device.hostname ?? null, device.mac ?? null);
      }
      return scanId;
    });
    return store();
  }

  /** Newest first, optional subnet filter, capped. */
  list(options: { subnet?: string; limit: number }): HistoryScan[] {
    const scans = options.subnet
      ? (this.db
          .query("SELECT id, subnet, scanned_at FROM scans WHERE subnet = ? ORDER BY id DESC LIMIT ?")
          .all(options.subnet, options.limit) as Array<{ id: number; subnet: string; scanned_at: string }>)
      : (this.db
          .query("SELECT id, subnet, scanned_at FROM scans ORDER BY id DESC LIMIT ?")
          .all(options.limit) as Array<{ id: number; subnet: string; scanned_at: string }>);

    if (scans.length === 0) return [];
    const ids = scans.map((scan) => scan.id);
    const placeholders = ids.map(() => "?").join(", ");
    const devices = this.db
      .query(
        `SELECT scan_id, ip, hostname, mac FROM scan_devices WHERE scan_id IN (${placeholders}) ORDER BY ip`,
      )
      .all(...ids) as Array<{ scan_id: number; ip: string; hostname: string | null; mac: string | null }>;

    const byScan = new Map<number, ScannedDevice[]>();
    for (const device of devices) {
      const list = byScan.get(device.scan_id) ?? [];
      list.push({ ip: device.ip, hostname: device.hostname, mac: device.mac });
      byScan.set(device.scan_id, list);
    }
    return scans.map((scan) => ({
      timestamp: scan.scanned_at,
      subnet: scan.subnet,
      devices: byScan.get(scan.id) ?? [],
    }));
  }

  /** Keeps only the most recent `keep` sweeps; returns how many scans were pruned. */
  prune(keep: number): number {
    const total = (this.db.query("SELECT count(*) AS n FROM scans").get() as { n: number }).n;
    if (total <= keep) return 0;
    // scan_devices rows disappear with their scans via the FK cascade.
    this.db
      .query("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)")
      .run(keep);
    const remaining = (this.db.query("SELECT count(*) AS n FROM scans").get() as { n: number }).n;
    return total - remaining; // count delta: FK-cascade deletes must not inflate the number
  }
}

// ---------------------------------------------------------------------------
// Users + sessions (argon2id hashing itself lives in the auth service)
// ---------------------------------------------------------------------------

export interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  role: string;
  created_at: string;
  updated_at: string;
}

export class UserRepo {
  constructor(private readonly db: Database) {}

  count(): number {
    return (this.db.query("SELECT count(*) AS n FROM users").get() as { n: number }).n;
  }

  create(username: string, passwordHash: string, role: "admin" | "operator" | "viewer" = "admin"): UserRow {
    const id = crypto.randomUUID();
    const now = nowIso();
    this.db
      .query("INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(id, username, passwordHash, role, now, now);
    return { id, username, password_hash: passwordHash, role, created_at: now, updated_at: now };
  }

  findByUsername(username: string): UserRow | undefined {
    return (this.db.query("SELECT * FROM users WHERE username = ?").get(username) as UserRow | null) ?? undefined;
  }
}

export class SessionRepo {
  constructor(private readonly db: Database) {}

  create(tokenHash: string, userId: string, expiresAtMs: number): void {
    this.db
      .query("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
      .run(tokenHash, userId, expiresAtMs, Date.now());
  }

  /** True when the hash matches an unexpired session. */
  isValid(tokenHash: string, now: number = Date.now()): boolean {
    const row = this.db
      .query("SELECT expires_at FROM sessions WHERE token_hash = ?")
      .get(tokenHash) as { expires_at: number } | null;
    if (!row) return false;
    if (row.expires_at <= now) {
      this.revoke(tokenHash);
      return false;
    }
    return true;
  }

  /**
   * Resolves a token hash to its session owner (for RBAC-aware auth).
   * Expired sessions are removed lazily, same as isValid.
   */
  resolve(
    tokenHash: string,
    now: number = Date.now(),
  ): { userId: string; username: string; role: string; expiresAtMs: number } | null {
    const row = this.db
      .query(
        `SELECT s.expires_at AS expires_at, u.id AS user_id, u.username AS username, u.role AS role
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as
      | { expires_at: number; user_id: string; username: string; role: string }
      | null;
    if (!row) return null;
    if (row.expires_at <= now) {
      this.revoke(tokenHash);
      return null;
    }
    return { userId: row.user_id, username: row.username, role: row.role, expiresAtMs: row.expires_at };
  }

  revoke(tokenHash: string): void {
    this.db.query("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  /** Opportunistic cleanup so the table never grows without bound. */
  pruneExpired(now: number = Date.now()): number {
    return this.db.query("DELETE FROM sessions WHERE expires_at <= ?").run(now).changes;
  }
}

// ---------------------------------------------------------------------------
// Import ledger
// ---------------------------------------------------------------------------

export class ImportLedger {
  constructor(private readonly db: Database) {}

  get(source: string): string | null {
    const row = this.db.query("SELECT detail FROM import_ledger WHERE source = ?").get(source) as { detail: string | null } | null;
    return row?.detail ?? null;
  }

  set(source: string, detail: string | null): void {
    this.db
      .query(
        `INSERT INTO import_ledger (source, detail, imported_at) VALUES (?, ?, ?)
         ON CONFLICT(source) DO UPDATE SET detail = excluded.detail, imported_at = excluded.imported_at`,
      )
      .run(source, detail, nowIso());
  }
}

// ---------------------------------------------------------------------------
// DNS: provider registry + query-log mirror (commit P, migration 006)
// ---------------------------------------------------------------------------

export interface DnsProviderRow {
  id: number;
  kind: string;
  base_url: string;
  status_json: string | null;
  last_checked_at: string | null;
}

/**
 * Registry of DNS instances Homelan has actually talked to — one row per
 * (kind, base_url), upserted on each successful query-log ingestion tick.
 * `status_json` is a last-known-state cache for offline display, never a
 * claim of current reachability.
 */
export class DnsProviderRepo {
  constructor(private readonly db: Database) {}

  /**
   * Upserts the instance just reached and returns its id. The snapshot is
   * replaced wholesale: it is a cache of the newest observation, not a log.
   */
  upsert(kind: string, baseUrl: string, statusJson: string | null, checkedAt: string): number {
    this.db
      .query(
        `INSERT INTO dns_providers (kind, base_url, status_json, last_checked_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(kind, base_url) DO UPDATE SET status_json = excluded.status_json, last_checked_at = excluded.last_checked_at`,
      )
      .run(kind, baseUrl, statusJson, checkedAt);
    const row = this.db
      .query("SELECT id FROM dns_providers WHERE kind = ? AND base_url = ?")
      .get(kind, baseUrl) as { id: number } | null;
    return row?.id ?? 0;
  }

  /** All registered instances, oldest first (registration order). */
  list(): DnsProviderRow[] {
    return this.db
      .query("SELECT id, kind, base_url, status_json, last_checked_at FROM dns_providers ORDER BY id")
      .all() as DnsProviderRow[];
  }

  findByKindAndBaseUrl(kind: string, baseUrl: string): DnsProviderRow | undefined {
    return (
      (this.db
        .query("SELECT id, kind, base_url, status_json, last_checked_at FROM dns_providers WHERE kind = ? AND base_url = ?")
        .get(kind, baseUrl) as DnsProviderRow | null) ?? undefined
    );
  }
}

/** One query-log row to insert (already mapped from a provider entry). */
export interface DnsQueryInsert {
  provider: string;
  clientIp: string;
  clientName: string | null;
  clientDeviceId: string | null;
  domain: string;
  qtype: string;
  qclass: string;
  responseStatus: string;
  reason: string;
  blocked: boolean;
  answers: string[];
  cached: boolean;
  elapsedMs: number;
  upstream: string | null;
  rules: Array<{ filterListId: number; text: string }>;
  answerDnssec: string | null;
  proto: string | null;
  at: string;
}

/** A stored query row, mapped back for reads. */
export interface DnsQueryRecord {
  id: number;
  provider: string;
  clientIp: string;
  clientName: string | null;
  clientDeviceId: string | null;
  domain: string;
  qtype: string;
  qclass: string;
  responseStatus: string;
  reason: string;
  blocked: boolean;
  answers: string[];
  cached: boolean;
  elapsedMs: number;
  upstream: string | null;
  rules: Array<{ filterListId: number; text: string }>;
  answerDnssec: string | null;
  proto: string | null;
  at: string;
}

interface DnsQueryRow {
  id: number;
  provider: string;
  client_ip: string;
  client_name: string | null;
  client_device_id: string | null;
  domain: string;
  qtype: string;
  qclass: string;
  response_status: string;
  reason: string;
  blocked: number;
  answers_json: string | null;
  cached: number;
  elapsed_ms: number;
  upstream: string | null;
  rules_json: string | null;
  answer_dnssec: string | null;
  proto: string | null;
  at: string;
}

function mapDnsQueryRow(row: DnsQueryRow): DnsQueryRecord {
  return {
    id: row.id,
    provider: row.provider,
    clientIp: row.client_ip,
    clientName: row.client_name,
    clientDeviceId: row.client_device_id,
    domain: row.domain,
    qtype: row.qtype,
    qclass: row.qclass,
    responseStatus: row.response_status,
    reason: row.reason,
    blocked: row.blocked === 1,
    answers: row.answers_json ? (JSON.parse(row.answers_json) as string[]) : [],
    cached: row.cached === 1,
    elapsedMs: row.elapsed_ms,
    upstream: row.upstream,
    rules: row.rules_json ? (JSON.parse(row.rules_json) as Array<{ filterListId: number; text: string }>) : [],
    answerDnssec: row.answer_dnssec,
    proto: row.proto,
    at: row.at,
  };
}

const DNS_QUERY_COLUMNS =
  "id, provider, client_ip, client_name, client_device_id, domain, qtype, qclass, response_status, reason, blocked, answers_json, cached, elapsed_ms, upstream, rules_json, answer_dnssec, proto, at";

/**
 * The query-log mirror (migration 006). Writes go through {@link insertMany}
 * only — INSERT OR IGNORE against the (provider, client_ip, domain, qtype,
 * at) key makes every page re-fetch a no-op, which is what lets ingestion
 * run on a timer without bookkeeping. Reads are newest-first and capped;
 * retention is the caller's job via {@link pruneBefore}.
 */
export class DnsQueryRepo {
  constructor(private readonly db: Database) {}

  /**
   * Bulk idempotent insert; returns how many rows were actually stored
   * (re-fetched entries are ignored, not counted). One transaction for the
   * whole batch: a page either lands entirely or not at all.
   */
  insertMany(rows: DnsQueryInsert[]): number {
    if (rows.length === 0) return 0;
    const insert = this.db.query(
      `INSERT OR IGNORE INTO dns_queries
         (provider, client_ip, client_name, client_device_id, domain, qtype, qclass,
          response_status, reason, blocked, answers_json, cached, elapsed_ms,
          upstream, rules_json, answer_dnssec, proto, at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    let inserted = 0;
    const store = this.db.transaction((): number => {
      for (const row of rows) {
        inserted += insert.run(
          row.provider,
          row.clientIp,
          row.clientName,
          row.clientDeviceId,
          row.domain,
          row.qtype,
          row.qclass,
          row.responseStatus,
          row.reason,
          row.blocked ? 1 : 0,
          JSON.stringify(row.answers),
          row.cached ? 1 : 0,
          row.elapsedMs,
          row.upstream,
          JSON.stringify(row.rules),
          row.answerDnssec,
          row.proto,
          row.at,
        ).changes;
      }
      return inserted;
    });
    return store();
  }

  /** Retention: deletes rows strictly older than the cutoff; returns the count. */
  pruneBefore(cutoffIso: string): number {
    return this.db.query("DELETE FROM dns_queries WHERE at < ?").run(cutoffIso).changes;
  }

  /** Newest first, capped, with optional filters (the DNS view's read side). */
  list(options: { limit: number; clientIp?: string; deviceId?: string; blocked?: boolean }): DnsQueryRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (options.clientIp) {
      clauses.push("client_ip = ?");
      params.push(options.clientIp);
    }
    if (options.deviceId) {
      clauses.push("client_device_id = ?");
      params.push(options.deviceId);
    }
    if (options.blocked !== undefined) {
      clauses.push("blocked = ?");
      params.push(options.blocked ? 1 : 0);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db
      .query(`SELECT ${DNS_QUERY_COLUMNS} FROM dns_queries ${where} ORDER BY at DESC, id DESC LIMIT ?`)
      .all(...params, options.limit) as DnsQueryRow[];
    return rows.map(mapDnsQueryRow);
  }

  count(): number {
    return (this.db.query("SELECT count(*) AS n FROM dns_queries").get() as { n: number }).n;
  }
}