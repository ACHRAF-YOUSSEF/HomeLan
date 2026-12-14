import type { Database } from "bun:sqlite";
export type { DeviceEventKind, IdentityKind, ObservationSource };

import type {
  AlertConfidence,
  AlertKind,
  AlertRecord,
  AnnouncementAudience,
  AnnouncementRecord,
  AttendanceDeviceRecord,
  AttendanceDeviceStatus,
  AttendanceEventRecord,
  AuditEntry,
  ConnectionStatus,
  DeviceCategory,
  DeviceEventKind,
  DeviceGroup,
  DeviceRecord,
  DnsCoverageEntry,
  DnsProfileSpec,
  DnsSyncStateRecord,
  DnsSyncStatus,
  HistoryScan,
  IdentityKind,
  InternetAccessState,
  ObservationSource,
  PolicyAssignmentInput,
  PolicyAssignmentRecord,
  PolicyHistoryRecord,
  PolicyKind,
  PolicyRecord,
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
    id: row.id,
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

  /**
   * Creates a never-seen placeholder row for an IP when none exists
   * (commit AB, office probe): operator-declared targets must not lose
   * their probe evidence. The placeholder claims nothing — no MAC, no
   * reachability. Returns false when a row for the IP already exists.
   */
  ensurePlaceholder(ip: string): boolean {
    return ensurePlaceholderDevice(this.db, ip);
  }

  /** Inserts a brand-new device row (first scan sighting or overlay import). */
  insert(record: DeviceRecord): string {
    const id = crypto.randomUUID();
    this.db
      .query(
        `INSERT INTO devices (id, ip, hostname, mac, vendor, mac_local, name, category, trusted,
           first_seen_at, last_seen_at, reachable, connection_status, internet_access,
           block_reason, open_ports, last_scan_subnet)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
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
    return id;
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
  /** Lookup by the permanent UUID identity (policy assignment targets). */
  byId(id: string): DeviceRecord | undefined {
    const row = this.db.query("SELECT * FROM devices WHERE id = ?").get(id) as DeviceRow | null;
    return row ? rowToDevice(row) : undefined;
  }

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
// 004 — labels only, never proof of what runs on a port. Migration 010 adds
// the curated `suspicious` flag the security loop's service detector reads.
// ---------------------------------------------------------------------------

export class ServiceSeedRepo {
  constructor(private readonly db: Database) {}

  list(): ServiceSeed[] {
    const rows = this.db
      .query("SELECT port, protocol, name, description, suspicious FROM service_seeds ORDER BY port, protocol")
      .all() as Array<{ port: number; protocol: string; name: string; description: string; suspicious: number }>;
    return rows.map((row) => ({
      port: row.port,
      protocol: row.protocol as ServiceSeed["protocol"],
      name: row.name,
      description: row.description,
      suspicious: row.suspicious === 1,
    }));
  }
}

// ---------------------------------------------------------------------------
// Alerts (model v2, commit W): device-keyed where a device exists, with the
// evidence/confidence/ack model the security-center detectors need.
//
// Dedup semantics (migration 009):
//   * a partial unique index keeps at most one LIVE (open|acknowledged)
//     alert per dedup_key, so detector ticks never spam;
//   * dismissed rows sit outside the index — a security detector may re-arm
//     after dismissal when its condition genuinely recurs;
//   * unknown_device keeps its commit-M stickiness contract (re-discovery
//     never re-opens a dismissed alert), enforced here in code by also
//     checking dismissed rows for that kind.
// ---------------------------------------------------------------------------

interface AlertRow {
  id: number;
  kind: string;
  device_id: string | null;
  device_ip: string | null;
  target_label: string;
  message: string;
  confidence: string | null;
  detector: string;
  evidence_json: string | null;
  dedup_key: string | null;
  status: string;
  created_at: string;
  acknowledged_at: string | null;
  dismissed_at: string | null;
}

const ALERT_SELECT = `SELECT a.id, a.kind, a.device_id, d.ip AS device_ip, a.target_label, a.message,
       a.confidence, a.detector, a.evidence_json, a.dedup_key, a.status, a.created_at, a.acknowledged_at, a.dismissed_at
FROM alerts a LEFT JOIN devices d ON d.id = a.device_id`;

function rowToAlert(row: AlertRow): AlertRecord {
  return {
    id: row.id,
    kind: row.kind as AlertRecord["kind"],
    deviceId: row.device_id,
    deviceIp: row.device_ip,
    targetLabel: row.target_label,
    message: row.message,
    confidence: row.confidence as AlertRecord["confidence"],
    detector: row.detector,
    evidence: row.evidence_json === null ? null : (JSON.parse(row.evidence_json) as Record<string, unknown>),
    dedupKey: row.dedup_key,
    status: row.status as AlertRecord["status"],
    createdAt: row.created_at,
    acknowledgedAt: row.acknowledged_at,
    dismissedAt: row.dismissed_at,
  };
}

/** Input for raising a detector alert (commit W). */
export interface AlertRaiseInput {
  kind: AlertKind;
  /** Device UUID when the finding is about a known device; null otherwise. */
  deviceId?: string | null;
  /** Human-readable subject — always set, even without a device row. */
  targetLabel: string;
  message: string;
  /** Heuristic confidence; deterministic findings (unknown_device) keep null. */
  confidence?: AlertConfidence | null;
  detector: string;
  /** Structured proof the detector saw; stored verbatim as JSON. */
  evidence?: Record<string, unknown> | null;
  /** Collapses repeats — at most one live alert per key. */
  dedupKey: string;
  at: string;
}

export class AlertRepo {
  constructor(private readonly db: Database) {}

  /**
   * Raises a detector alert. Returns the new record, or null when a live
   * alert with the same dedup key exists (open or acknowledged) — or, for
   * the sticky unknown_device kind, when ANY row with that key exists.
   */
  raise(input: AlertRaiseInput): AlertRecord | null {
    const sticky = input.kind === "unknown_device";
    const existing = sticky
      ? this.db.query("SELECT id FROM alerts WHERE dedup_key = ? LIMIT 1").get(input.dedupKey)
      : this.db.query("SELECT id FROM alerts WHERE dedup_key = ? AND status != 'dismissed' LIMIT 1").get(input.dedupKey);
    if (existing) return null;

    const result = this.db
      .query(`INSERT INTO alerts (kind, device_id, target_label, message, confidence, detector, evidence_json, dedup_key, status, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)`)
      .run(
        input.kind,
        input.deviceId ?? null,
        input.targetLabel,
        input.message,
        input.confidence ?? null,
        input.detector,
        input.evidence === undefined || input.evidence === null ? null : JSON.stringify(input.evidence),
        input.dedupKey,
        input.at,
      );
    return this.get(Number(result.lastInsertRowid)) ?? null;
  }

  /**
   * Raises the unknown-device alert for `deviceId` (commit M path, kept as
   * the deterministic wrapper): sticky — an alert for that device in ANY
   * status suppresses re-raising. The message is an evidence snapshot taken
   * at raise time; the IP shown to users is resolved live via the join, so
   * moves never stale it.
   */
  raiseUnknownDevice(deviceId: string, message: string, at: string): AlertRecord | null {
    return this.raise({
      kind: "unknown_device",
      deviceId,
      targetLabel: deviceId, // refined to the device IP by the join at read time
      message,
      detector: "discovery",
      dedupKey: `unknown_device:${deviceId}`,
      at,
    });
  }

  /** The alert for a device, or undefined when it has none. */
  getByDeviceId(deviceId: string): AlertRecord | undefined {
    const row = this.db.query(`${ALERT_SELECT} WHERE a.device_id = ?`).get(deviceId) as AlertRow | null;
    return row ? rowToAlert(row) : undefined;
  }

  /** The alert by id, or undefined — used by the ack/dismiss routes' 404 checks. */
  get(id: number): AlertRecord | undefined {
    const row = this.db.query(`${ALERT_SELECT} WHERE a.id = ?`).get(id) as AlertRow | null;
    return row ? rowToAlert(row) : undefined;
  }

  /** All alerts, live (open, then acknowledged) first, newest within each. */
  list(): AlertRecord[] {
    const rows = this.db
      .query(`${ALERT_SELECT} ORDER BY CASE a.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
              a.created_at DESC, a.id DESC`)
      .all() as AlertRow[];
    return rows.map(rowToAlert);
  }

  /** Open alerts only — the badge counts these; acknowledged stays visible
   *  in the list but out of the badge. */
  countOpen(): number {
    const row = this.db.query("SELECT count(*) AS n FROM alerts WHERE status = 'open'").get() as { n: number };
    return row.n;
  }

  /**
   * Acknowledges one open alert: "seen, still under investigation". Only
   * open alerts acknowledge; re-acknowledging is a no-op (false).
   */
  acknowledgeById(id: number, at: string): boolean {
    const result = this.db
      .query("UPDATE alerts SET status = 'acknowledged', acknowledged_at = ? WHERE id = ? AND status = 'open'")
      .run(at, id);
    return result.changes > 0;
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

  /**
   * Dismisses one alert by id (open or acknowledged); false when it does
   * not exist or is already dismissed. Dismissal is terminal for that row.
   */
  dismissById(id: number, at: string): boolean {
    const result = this.db
      .query("UPDATE alerts SET status = 'dismissed', dismissed_at = ? WHERE id = ? AND status != 'dismissed'")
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

  /**
   * Ensures the registry row exists (without touching the status cache) and
   * returns its id — used by callers that need the sync-state anchor before
   * any successful ingestion tick has run.
   */
  ensure(kind: string, baseUrl: string): number {
    this.db
      .query("INSERT OR IGNORE INTO dns_providers (kind, base_url, status_json, last_checked_at) VALUES (?, ?, NULL, NULL)")
      .run(kind, baseUrl);
    const row = this.db
      .query("SELECT id FROM dns_providers WHERE kind = ? AND base_url = ?")
      .get(kind, baseUrl) as { id: number } | null;
    return row?.id ?? 0;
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

/**
 * A query row narrowed for the security loop's DNS heuristics (commit Y):
 * just the fields the detectors evaluate, so a window scan never parses the
 * answers/rules JSON of thousands of rows.
 */
export interface DnsHeuristicRow {
  clientIp: string;
  clientDeviceId: string | null;
  clientName: string | null;
  domain: string;
  responseStatus: string;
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

  /**
   * The raw window the security loop's DNS heuristics evaluate (commit Y):
   * every query at or after `sinceIso`, newest first, capped. Narrower than
   * {@link list} on purpose — the detectors need client/domain/status only.
   * The cap keeps a pathological window bounded (a single tunneling client
   * can outpace retention); a capped read still carries the volume signal,
   * because the newest `limit` rows of a ≥ limit window are exactly what the
   * detectors count.
   */
  windowRows(options: { sinceIso: string; limit: number }): DnsHeuristicRow[] {
    const rows = this.db
      .query(
        `SELECT client_ip, client_device_id, client_name, domain, response_status, at
           FROM dns_queries
          WHERE at >= ?
          ORDER BY at DESC, id DESC
          LIMIT ?`,
      )
      .all(options.sinceIso, options.limit) as Array<{
      client_ip: string;
      client_device_id: string | null;
      client_name: string | null;
      domain: string;
      response_status: string;
      at: string;
    }>;
    return rows.map((row) => ({
      clientIp: row.client_ip,
      clientDeviceId: row.client_device_id,
      clientName: row.client_name,
      domain: row.domain,
      responseStatus: row.response_status,
      at: row.at,
    }));
  }

  /**
   * Per-client coverage for a window (audit §16.6): query volume per client
   * IP, aggregated from the mirror only — never a live probe, so stored
   * history stays honest while an instance is unreachable. Grouping keeps
   * the ingest-time device-id snapshot as-is: one IP whose snapshot changed
   * mid-window (DHCP churn) reports as two rows rather than a guessed merge.
   */
  coverage(options: { sinceIso: string; limit: number }): DnsCoverageEntry[] {
    const rows = this.db
      .query(
        `SELECT client_ip,
                client_device_id,
                count(*) AS queries,
                sum(blocked) AS blocked,
                max(client_name) AS client_name,
                min(at) AS first_at,
                max(at) AS last_at
           FROM dns_queries
          WHERE at >= ?
          GROUP BY client_ip, client_device_id
          ORDER BY queries DESC, client_ip ASC
          LIMIT ?`,
      )
      .all(options.sinceIso, options.limit) as DnsCoverageRow[];
    return rows.map((row) => ({
      clientIp: row.client_ip,
      clientName: row.client_name,
      clientDeviceId: row.client_device_id,
      queries: row.queries,
      blocked: row.blocked,
      firstAt: row.first_at,
      lastAt: row.last_at,
    }));
  }
}

interface DnsCoverageRow {
  client_ip: string;
  client_device_id: string | null;
  queries: number;
  blocked: number;
  client_name: string | null;
  first_at: string;
  last_at: string;
}
// ---------------------------------------------------------------------------
// DNS policies (commit Q, migration 007): the authoritative policy store.
//
// Invariants enforced here (in one transaction per mutation):
//   * every mutation bumps the policy revision counter (system_settings key
//     'policy_revision') so reconciliation can always tell "policy changed
//     since last sync";
//   * every mutation appends a policy_history row with a before/after diff;
//   * assignment targets are validated to exist (target_id is polymorphic and
//     cannot carry a DB-level FK);
//   * duplicate assignments within one policy are rejected, not merged.
// ---------------------------------------------------------------------------

const POLICY_REVISION_KEY = "policy_revision";

interface PolicyRow {
  id: string;
  kind: string;
  name: string;
  spec_json: string;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

interface PolicyAssignmentRow {
  policy_id: string;
  target_type: string;
  target_id: string;
  priority: number;
  valid_from: string | null;
  valid_until: string | null;
}

function mapPolicyAssignment(row: PolicyAssignmentRow): PolicyAssignmentRecord {
  return {
    policyId: row.policy_id,
    targetType: row.target_type as PolicyAssignmentRecord["targetType"],
    targetId: row.target_id,
    priority: row.priority,
    validFrom: row.valid_from,
    validUntil: row.valid_until,
  };
}

export class PolicyRepo {
  constructor(private readonly db: Database) {}

  // ------------------------------------------------------------- revision

  /** The current policy revision (0 until the first mutation). */
  currentRevision(): number {
    const row = this.db
      .query("SELECT value FROM system_settings WHERE key = ?")
      .get(POLICY_REVISION_KEY) as { value: string } | null;
    if (!row) return 0;
    try {
      const value = JSON.parse(row.value);
      return typeof value === "number" && Number.isFinite(value) ? value : 0;
    } catch {
      return 0; // a corrupt counter must never brick the store; it restarts at 1
    }
  }

  private bumpRevision(): number {
    const next = this.currentRevision() + 1;
    this.db
      .query(
        `INSERT INTO system_settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      )
      .run(POLICY_REVISION_KEY, JSON.stringify(next));
    return next;
  }

  // -------------------------------------------------------------- history

  private appendHistory(policyId: string, action: PolicyHistoryRecord["action"], actor: string, diff: unknown): void {
    this.db
      .query("INSERT INTO policy_history (policy_id, action, actor, diff_json, at) VALUES (?, ?, ?, ?, ?)")
      .run(policyId, action, actor, JSON.stringify(diff), nowIso());
  }

  /** One policy's change trail, newest first. */
  historyFor(policyId: string): PolicyHistoryRecord[] {
    const rows = this.db
      .query("SELECT id, policy_id, action, actor, diff_json, at FROM policy_history WHERE policy_id = ? ORDER BY id DESC")
      .all(policyId) as Array<{ id: number; policy_id: string; action: string; actor: string; diff_json: string | null; at: string }>;
    return rows.map((row) => ({
      id: row.id,
      policyId: row.policy_id,
      action: row.action as PolicyHistoryRecord["action"],
      actor: row.actor,
      diff: row.diff_json === null ? null : (JSON.parse(row.diff_json) as unknown),
      at: row.at,
    }));
  }

  // ------------------------------------------------------------- validate

  /** Throws when an assignment target does not exist (polymorphic FK stand-in). */
  private requireTarget(targetType: PolicyAssignmentInput["targetType"], targetId: string): void {
    const table = targetType === "device" ? "devices" : "device_groups";
    const found = this.db.query(`SELECT 1 FROM ${table} WHERE id = ?`).get(targetId);
    if (!found) {
      throw new Error(`assignment target '${targetId}' is not an existing ${targetType === "device" ? "device" : "group"}`);
    }
  }

  private insertAssignments(policyId: string, assignments: PolicyAssignmentInput[]): void {
    const seen = new Set<string>();
    for (const assignment of assignments) {
      const key = `${assignment.targetType}:${assignment.targetId}`;
      if (seen.has(key)) throw new Error(`duplicate assignment for ${key}`);
      seen.add(key);
      this.requireTarget(assignment.targetType, assignment.targetId);
      this.db
        .query(
          `INSERT INTO policy_assignments (policy_id, target_type, target_id, priority, valid_from, valid_until)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          policyId,
          assignment.targetType,
          assignment.targetId,
          Number.isFinite(assignment.priority) ? Math.trunc(assignment.priority) : 0,
          assignment.validFrom ?? null,
          assignment.validUntil ?? null,
        );
    }
  }

  // ----------------------------------------------------------------- CRUD

  /** All policies with their assignments (stable order: creation, then id). */
  list(): PolicyRecord[] {
    const policies = this.db.query("SELECT * FROM policies ORDER BY created_at, id").all() as PolicyRow[];
    const assignments = this.db
      .query("SELECT * FROM policy_assignments ORDER BY priority DESC, target_type, target_id")
      .all() as PolicyAssignmentRow[];
    const byPolicy = new Map<string, PolicyAssignmentRecord[]>();
    for (const row of assignments) {
      const list = byPolicy.get(row.policy_id) ?? [];
      list.push(mapPolicyAssignment(row));
      byPolicy.set(row.policy_id, list);
    }
    return policies.map((row) => this.toRecord(row, byPolicy.get(row.id) ?? []));
  }

  get(id: string): PolicyRecord | undefined {
    const row = this.db.query("SELECT * FROM policies WHERE id = ?").get(id) as PolicyRow | null;
    if (!row) return undefined;
    const assignments = (this.db
      .query("SELECT * FROM policy_assignments WHERE policy_id = ? ORDER BY priority DESC, target_type, target_id")
      .all(id) as PolicyAssignmentRow[]).map(mapPolicyAssignment);
    return this.toRecord(row, assignments);
  }

  private toRecord(row: PolicyRow, assignments: PolicyAssignmentRecord[]): PolicyRecord {
    let spec: DnsProfileSpec = { blockDomains: [], allowDomains: [] };
    try {
      const parsed = JSON.parse(row.spec_json) as DnsProfileSpec;
      if (Array.isArray(parsed?.blockDomains) && Array.isArray(parsed?.allowDomains)) spec = parsed;
    } catch {
      // A corrupt spec degrades to empty rather than bricking every read;
      // the engine refuses to enforce it and says so.
    }
    return {
      id: row.id,
      kind: row.kind as PolicyKind,
      name: row.name,
      spec,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      assignments,
    };
  }

  create(input: { kind: PolicyKind; name: string; spec: DnsProfileSpec; createdBy: string | null; assignments?: PolicyAssignmentInput[] }, actor: string): PolicyRecord {
    const id = crypto.randomUUID();
    const at = nowIso();
    const name = input.name.trim().slice(0, 80);
    if (!name) throw new Error("policy name is required");
    this.db.transaction(() => {
      this.db
        .query("INSERT INTO policies (id, kind, name, spec_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .run(id, input.kind, name, JSON.stringify(input.spec), input.createdBy, at, at);
      this.insertAssignments(id, input.assignments ?? []);
      this.appendHistory(id, "created", actor, { after: { kind: input.kind, name, spec: input.spec, assignments: input.assignments ?? [] } });
      this.bumpRevision();
    })();
    return this.get(id)!;
  }

  /**
   * Partial update: `name`/`spec` when provided, `assignments` replaces the
   * full set when provided (admission-list style, like the rule slot itself).
   */
  update(id: string, patch: { name?: string; spec?: DnsProfileSpec; assignments?: PolicyAssignmentInput[] }, actor: string): PolicyRecord | undefined {
    const before = this.get(id);
    if (!before) return undefined;
    const at = nowIso();
    const name = patch.name === undefined ? before.name : patch.name.trim().slice(0, 80);
    if (!name) throw new Error("policy name is required");
    const spec = patch.spec ?? before.spec;
    this.db.transaction(() => {
      this.db
        .query("UPDATE policies SET name = ?, spec_json = ?, updated_at = ? WHERE id = ?")
        .run(name, JSON.stringify(spec), at, id);
      if (patch.assignments !== undefined) {
        this.db.query("DELETE FROM policy_assignments WHERE policy_id = ?").run(id);
        this.insertAssignments(id, patch.assignments);
      }
      this.appendHistory(id, "updated", actor, {
        before: { name: before.name, spec: before.spec, assignments: before.assignments },
        after: { name, spec, ...(patch.assignments !== undefined ? { assignments: patch.assignments } : {}) },
      });
      this.bumpRevision();
    })();
    return this.get(id);
  }

  remove(id: string, actor: string): boolean {
    const before = this.get(id);
    if (!before) return false;
    this.db.transaction(() => {
      this.appendHistory(id, "deleted", actor, { before: { name: before.name, spec: before.spec, kind: before.kind } });
      this.db.query("DELETE FROM policies WHERE id = ?").run(id); // assignments cascade
      this.bumpRevision();
    })();
    return true;
  }
}

export interface DnsSyncStateInput {
  providerId: number;
  policyRevision: number;
  lastSyncAt: string;
  status: DnsSyncStatus;
  error: string | null;
  appliedRules: string[];
}

/**
 * Reconciliation state per DNS instance (migration 007). One row per
 * registered provider; `record` upserts the outcome of the latest sync
 * attempt — it is the most recent state, never a log (the policy_history and
 * the app audit stream carry the trail).
 */
export class DnsSyncStateRepo {
  constructor(private readonly db: Database) {}

  get(providerId: number): DnsSyncStateRecord | undefined {
    const row = this.db
      .query("SELECT provider_id, policy_revision, last_sync_at, status, error, applied_rules_json FROM dns_sync_state WHERE provider_id = ?")
      .get(providerId) as { provider_id: number; policy_revision: number; last_sync_at: string | null; status: string; error: string | null; applied_rules_json: string | null } | null;
    if (!row) return undefined;
    let appliedRules: string[] = [];
    try {
      const parsed = row.applied_rules_json === null ? [] : (JSON.parse(row.applied_rules_json) as unknown);
      if (Array.isArray(parsed)) appliedRules = parsed.filter((item): item is string => typeof item === "string");
    } catch {
      appliedRules = [];
    }
    return {
      providerId: row.provider_id,
      policyRevision: row.policy_revision,
      lastSyncAt: row.last_sync_at,
      status: row.status as DnsSyncStatus,
      error: row.error,
      appliedRules,
    };
  }

  record(input: DnsSyncStateInput): void {
    this.db
      .query(
        `INSERT INTO dns_sync_state (provider_id, policy_revision, last_sync_at, status, error, applied_rules_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(provider_id) DO UPDATE SET
           policy_revision = excluded.policy_revision,
           last_sync_at = excluded.last_sync_at,
           status = excluded.status,
           error = excluded.error,
           applied_rules_json = excluded.applied_rules_json`,
      )
      .run(input.providerId, input.policyRevision, input.lastSyncAt, input.status, input.error, JSON.stringify(input.appliedRules));
  }
}

// ---------------------------------------------------------------------------
// Traffic: flow mirror + capture-source registry (commit U, migration 008)
// ---------------------------------------------------------------------------

/** One flow to upsert (already mapped from an engine flow row). */
export interface TrafficFlowInsert {
  srcIp: string;
  dstIp: string;
  srcDeviceId: string | null;
  dstDeviceId: string | null;
  srcPort: number | null;
  dstPort: number | null;
  proto: string;
  service: string | null;
  bytes: number;
  packets: number;
  firstAt: string;
  lastAt: string;
  captureSource: string;
  direction: string;
}

/** A stored flow row, mapped back for reads. */
export interface TrafficFlowRecord {
  id: number;
  srcIp: string;
  dstIp: string;
  srcDeviceId: string | null;
  dstDeviceId: string | null;
  srcPort: number | null;
  dstPort: number | null;
  proto: string;
  service: string | null;
  bytes: number;
  packets: number;
  firstAt: string;
  lastAt: string;
  captureSource: string;
  direction: string;
}

interface TrafficFlowRow {
  id: number;
  src_ip: string;
  dst_ip: string;
  src_device_id: string | null;
  dst_device_id: string | null;
  src_port: number | null;
  dst_port: number | null;
  proto: string;
  service: string | null;
  bytes: number;
  packets: number;
  first_at: string;
  last_at: string;
  capture_source: string;
  direction: string;
}

function mapTrafficFlowRow(row: TrafficFlowRow): TrafficFlowRecord {
  return {
    id: row.id,
    srcIp: row.src_ip,
    dstIp: row.dst_ip,
    srcDeviceId: row.src_device_id,
    dstDeviceId: row.dst_device_id,
    srcPort: row.src_port,
    dstPort: row.dst_port,
    proto: row.proto,
    service: row.service,
    bytes: row.bytes,
    packets: row.packets,
    firstAt: row.first_at,
    lastAt: row.last_at,
    captureSource: row.capture_source,
    direction: row.direction,
  };
}

const TRAFFIC_FLOW_COLUMNS =
  "id, src_ip, dst_ip, src_device_id, dst_device_id, src_port, dst_port, proto, service, bytes, packets, first_at, last_at, capture_source, direction";

/**
 * The flow mirror (migration 008). Upsert semantics, honestly derived from
 * the engine's contract: the engine's aggregates are session-cumulative, so
 * a re-ingested flow REPLACES bytes/packets/window wholesale, while the
 * device links are ingest-time snapshots that are never rewritten once set
 * (COALESCE keeps an existing snapshot; SET NULL keeps the row when the
 * device disappears). Retention prunes by `last_at` age.
 */
export class TrafficFlowRepo {
  constructor(private readonly db: Database) {}

  /**
   * Bulk upsert; returns how many rows were touched (inserted or updated).
   * One transaction for the whole batch. Device links arrive pre-resolved
   * (the ingest service snapshots them) and are never rewritten once set.
   */
  upsertMany(rows: TrafficFlowInsert[]): number {
    if (rows.length === 0) return 0;
    const insert = this.db.query(
      `INSERT INTO traffic_flows
         (src_ip, dst_ip, src_device_id, dst_device_id, src_port, dst_port, proto, service,
          bytes, packets, first_at, last_at, capture_source, direction)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (src_ip, dst_ip, src_port_key, dst_port_key, proto, capture_source)
       DO UPDATE SET
         bytes = excluded.bytes,
         packets = excluded.packets,
         first_at = excluded.first_at,
         last_at = excluded.last_at,
         service = excluded.service,
         direction = excluded.direction,
         src_device_id = COALESCE(traffic_flows.src_device_id, excluded.src_device_id),
         dst_device_id = COALESCE(traffic_flows.dst_device_id, excluded.dst_device_id)`,
    );
    let touched = 0;
    const store = this.db.transaction((): number => {
      for (const row of rows) {
        touched += insert.run(
          row.srcIp,
          row.dstIp,
          row.srcDeviceId,
          row.dstDeviceId,
          row.srcPort,
          row.dstPort,
          row.proto,
          row.service,
          row.bytes,
          row.packets,
          row.firstAt,
          row.lastAt,
          row.captureSource,
          row.direction,
        ).changes;
      }
      return touched;
    });
    return store();
  }

  /** Retention: deletes flows whose window closed before the cutoff; returns the count. */
  pruneBefore(cutoffIso: string): number {
    return this.db.query("DELETE FROM traffic_flows WHERE last_at < ?").run(cutoffIso).changes;
  }

  /** Newest-window first, capped, with optional filters (the traffic view's read side). */
  list(options: { limit: number; srcIp?: string; dstIp?: string; deviceId?: string; proto?: string }): TrafficFlowRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (options.srcIp) {
      clauses.push("src_ip = ?");
      params.push(options.srcIp);
    }
    if (options.dstIp) {
      clauses.push("dst_ip = ?");
      params.push(options.dstIp);
    }
    if (options.deviceId) {
      clauses.push("(src_device_id = ? OR dst_device_id = ?)");
      params.push(options.deviceId, options.deviceId);
    }
    if (options.proto) {
      clauses.push("proto = ?");
      params.push(options.proto);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db
      .query(`SELECT ${TRAFFIC_FLOW_COLUMNS} FROM traffic_flows ${where} ORDER BY last_at DESC, id DESC LIMIT ?`)
      .all(...params, options.limit) as TrafficFlowRow[];
    return rows.map(mapTrafficFlowRow);
  }

  count(): number {
    return (this.db.query("SELECT count(*) AS n FROM traffic_flows").get() as { n: number }).n;
  }
}

/** A capture-source registry row (migration 008). */
export interface CaptureSourceRow {
  id: number;
  kind: string;
  interface: string | null;
  active: boolean;
  error: string | null;
  status_json: string | null;
  last_seen_at: string | null;
}

/**
 * Registry of capture sources Homelan has actually talked to (audit §12).
 * One row per (kind, interface) — interface NULL-safe via the generated
 * key column. `status_json`/`last_seen_at` are a last-known-state cache for
 * offline display, never a claim of current capture.
 */
export class CaptureSourceRepo {
  constructor(private readonly db: Database) {}

  /**
   * Upserts the engine capture row from the newest status snapshot. The
   * engine captures on exactly one interface at a time, so the registry
   * keeps exactly one engine_capture row: a changed interface REPLACES the
   * old row rather than accumulating history (this table is a status
   * cache, not a log). A successful poll clears the recorded error.
   */
  upsertEngine(statusJson: string, interfaceName: string | null, active: boolean, seenAt: string): number {
    this.db.transaction((): void => {
      this.db
        .query("DELETE FROM capture_sources WHERE kind = 'engine_capture' AND interface_key IS NOT ?")
        .run(interfaceName ?? "");
      this.db
        .query(
          `INSERT INTO capture_sources (kind, interface, active, error, status_json, last_seen_at)
           VALUES ('engine_capture', ?, ?, NULL, ?, ?)
           ON CONFLICT (kind, interface_key) DO UPDATE SET
             active = excluded.active,
             error = NULL,
             status_json = excluded.status_json,
             last_seen_at = excluded.last_seen_at`,
        )
        .run(interfaceName, active ? 1 : 0, statusJson, seenAt);
    })();
    const row = this.db
      .query("SELECT id FROM capture_sources WHERE kind = 'engine_capture' AND interface_key = ?")
      .get(interfaceName ?? "") as { id: number } | null;
    return row?.id ?? 0;
  }

  /**
   * Records a polling failure on the engine row(s) without touching the
   * status cache or the last-known active flag — an unreachable engine does
   * not mean capture stopped. Inserts a placeholder row when the engine has
   * never been polled successfully yet.
   */
  recordEngineError(message: string): void {
    const updated = this.db
      .query("UPDATE capture_sources SET error = ? WHERE kind = 'engine_capture'")
      .run(message).changes;
    if (updated === 0) {
      this.db
        .query(
          `INSERT INTO capture_sources (kind, interface, active, error, status_json, last_seen_at)
           VALUES ('engine_capture', NULL, 0, ?, NULL, NULL)`,
        )
        .run(message);
    }
  }

  list(): CaptureSourceRow[] {
    const rows = this.db
      .query(
        `SELECT id, kind, interface, active, error, status_json, last_seen_at FROM capture_sources ORDER BY id`,
      )
      .all() as Array<Omit<CaptureSourceRow, "active"> & { active: number }>;
    return rows.map((row) => ({ ...row, active: row.active === 1 }));
  }
}

// ---------------------------------------------------------------------------
// Announcements (Phase 6, commit AA — migration 011)
// ---------------------------------------------------------------------------

interface AnnouncementRow {
  id: string;
  title: string;
  body: string;
  audience: string;
  author: string;
  created_at: string;
  expires_at: string | null;
}

function rowToAnnouncement(row: AnnouncementRow): AnnouncementRecord {
  let audience: AnnouncementAudience[];
  try {
    const parsed = JSON.parse(row.audience) as unknown;
    audience = Array.isArray(parsed) && parsed.length > 0 ? (parsed as AnnouncementAudience[]) : ["all"];
  } catch {
    // Corrupt audience JSON must not take the whole list down: fall back to
    // the default rather than throwing at read time.
    audience = ["all"];
  }
  return {
    id: row.id,
    title: row.title,
    body: row.body,
    audience,
    author: row.author,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

/**
 * Persistence for dashboard announcements. Reads are role-filtered: a note
 * is visible to a caller when its audience contains "all" or the caller's
 * own role — the server never hands over a targeted note it was not
 * addressed to. Expiry is NOT filtered at read time: an expired record
 * stays visible (dimmed) until deleted, so an admin can always clean the
 * medium up; readers render the expired state from `expiresAt`.
 */
export class AnnouncementRepo {
  constructor(private readonly db: Database) {}

  /** Announcements visible to `role`, newest first. */
  listFor(role: string): AnnouncementRecord[] {
    const rows = this.db
      .query("SELECT id, title, body, audience, author, created_at, expires_at FROM announcements ORDER BY created_at DESC, rowid DESC")
      .all() as AnnouncementRow[];
    return rows
      .map(rowToAnnouncement)
      .filter((a) => a.audience.includes("all") || a.audience.includes(role as AnnouncementAudience));
  }

  /** Every announcement, newest first — admin-only view of the full set. */
  listAll(): AnnouncementRecord[] {
    const rows = this.db
      .query("SELECT id, title, body, audience, author, created_at, expires_at FROM announcements ORDER BY created_at DESC, rowid DESC")
      .all() as AnnouncementRow[];
    return rows.map(rowToAnnouncement);
  }

  /** Inserts an announcement; returns the stored record. */
  create(input: { title: string; body: string; audience: AnnouncementAudience[]; author: string; createdAt: string; expiresAt: string | null }): AnnouncementRecord {
    const id = crypto.randomUUID();
    this.db
      .query("INSERT INTO announcements (id, title, body, audience, author, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(id, input.title, input.body, JSON.stringify(input.audience), input.author, input.createdAt, input.expiresAt);
    const row = this.db
      .query("SELECT id, title, body, audience, author, created_at, expires_at FROM announcements WHERE id = ?")
      .get(id) as AnnouncementRow;
    return rowToAnnouncement(row);
  }

  /** Removes an announcement by id; false when no row matched. */
  deleteById(id: string): boolean {
    return this.db.query("DELETE FROM announcements WHERE id = ?").run(id).changes > 0;
  }
}

// ---------------------------------------------------------------------------
// Attendance (Phase 7): registered terminals + synced punch pointers.
// Strictly separate from network telemetry (audit §12); no biometrics, no
// raw payloads — record_ref is a pointer (audit §14.6).
// ---------------------------------------------------------------------------

interface AttendanceDeviceRow {
  id: string;
  model: string;
  host: string;
  port: number;
  status: string;
  created_at: string;
  updated_at: string;
}

function rowToAttendanceDevice(row: AttendanceDeviceRow): AttendanceDeviceRecord {
  return {
    id: row.id,
    model: row.model,
    host: row.host,
    port: row.port,
    status: row.status as AttendanceDeviceStatus,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

interface AttendanceEventRow {
  id: string;
  device_id: string;
  record_ref: string;
  at: string;
}

function rowToAttendanceEvent(row: AttendanceEventRow): AttendanceEventRecord {
  let recordRef: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(row.record_ref);
    recordRef = typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : { raw: row.record_ref };
  } catch {
    // Corrupt pointer: surface it honestly rather than dropping the event.
    recordRef = { raw: row.record_ref, corrupt: true };
  }
  return { id: row.id, deviceId: row.device_id, recordRef, at: row.at };
}

export class AttendanceRepo {
  constructor(private readonly db: Database) {}

  // -- devices --------------------------------------------------------------

  /** Registered terminals, oldest first (registration order is the sane list order). */
  listDevices(): AttendanceDeviceRecord[] {
    const rows = this.db
      .query("SELECT id, model, host, port, status, created_at, updated_at FROM attendance_devices ORDER BY created_at ASC, rowid ASC")
      .all() as AttendanceDeviceRow[];
    return rows.map(rowToAttendanceDevice);
  }

  /** One terminal by id, or null. */
  getDevice(id: string): AttendanceDeviceRecord | null {
    const row = this.db
      .query("SELECT id, model, host, port, status, created_at, updated_at FROM attendance_devices WHERE id = ?")
      .get(id) as AttendanceDeviceRow | null;
    return row ? rowToAttendanceDevice(row) : null;
  }

  /** Registers a terminal; status starts 'unknown' — nothing has been observed. */
  createDevice(input: { model: string; host: string; port: number }): AttendanceDeviceRecord {
    const id = crypto.randomUUID();
    const now = nowIso();
    this.db
      .query("INSERT INTO attendance_devices (id, model, host, port, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'unknown', ?, ?)")
      .run(id, input.model, input.host, input.port, now, now);
    return this.getDevice(id)!;
  }

  /** Records the terminal's last observed lifecycle state; false when no row matched. */
  setStatus(id: string, status: AttendanceDeviceStatus): boolean {
    return this.db
      .query("UPDATE attendance_devices SET status = ?, updated_at = ? WHERE id = ?")
      .run(status, nowIso(), id).changes > 0;
  }

  /**
   * Removes a terminal and (via ON DELETE CASCADE) its punch history —
   * removing a data source removes its data, the privacy-correct default.
   */
  deleteDevice(id: string): boolean {
    return this.db.query("DELETE FROM attendance_devices WHERE id = ?").run(id).changes > 0;
  }

  /** Total terminals registered. */
  countDevices(): number {
    return (this.db.query("SELECT count(*) AS n FROM attendance_devices").get() as { n: number }).n;
  }

  // -- events ---------------------------------------------------------------

  /**
   * Punch pointers for one terminal, newest first. `olderThan` is an
   * RFC3339 cursor (strictly-older semantics, same as the DNS query log);
   * `limit` caps the page (default 200, hard cap 1000).
   */
  listEvents(deviceId: string, options: { limit?: number; olderThan?: string | null } = {}): AttendanceEventRecord[] {
    const limit = Math.min(Math.max(options.limit ?? 200, 1), 1000);
    const clauses = ["device_id = ?"];
    const params: Array<string | number> = [deviceId];
    if (options.olderThan) {
      clauses.push("at < ?");
      params.push(options.olderThan);
    }
    const rows = this.db
      .query(`SELECT id, device_id, record_ref, at FROM attendance_events WHERE ${clauses.join(" AND ")} ORDER BY at DESC, rowid DESC LIMIT ?`)
      .all(...params, limit) as AttendanceEventRow[];
    return rows.map(rowToAttendanceEvent);
  }

  /**
   * Newest-first punch pointers for an export, capped at `max` (hard cap
   * 100k). This is deliberately NOT the paging ceiling of listEvents —
   * exports fetch history in one pass; the caller decides the cap and
   * reports truncation honestly.
   */
  listEventsForExport(deviceId: string, max: number): AttendanceEventRecord[] {
    const rows = this.db
      .query("SELECT id, device_id, record_ref, at FROM attendance_events WHERE device_id = ? ORDER BY at DESC, rowid DESC LIMIT ?")
      .all(deviceId, Math.min(Math.max(Math.trunc(max), 1), 100_000)) as AttendanceEventRow[];
    return rows.map(rowToAttendanceEvent);
  }

  /**
   * Inserts punch pointers for one terminal; returns how many were stored.
   * Deduplication is the caller's job (a future sync compares refs against
   * what is already stored) — this repo stays a dumb, transactional sink.
   */
  insertEvents(deviceId: string, records: Array<{ recordRef: Record<string, unknown>; at: string }>): number {
    const store = this.db.transaction((): number => {
      const insert = this.db.query("INSERT INTO attendance_events (id, device_id, record_ref, at) VALUES (?, ?, ?, ?)");
      let inserted = 0;
      for (const record of records) {
        insert.run(crypto.randomUUID(), deviceId, JSON.stringify(record.recordRef), record.at);
        inserted += 1;
      }
      return inserted;
    });
    return store();
  }

  /** Total stored punch pointers (optionally for one terminal). */
  countEvents(deviceId?: string): number {
    if (deviceId) {
      return (this.db.query("SELECT count(*) AS n FROM attendance_events WHERE device_id = ?").get(deviceId) as { n: number }).n;
    }
    return (this.db.query("SELECT count(*) AS n FROM attendance_events").get() as { n: number }).n;
  }
}
