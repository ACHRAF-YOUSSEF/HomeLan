import type { Database } from "bun:sqlite";
import type {
  AuditEntry,
  ConnectionStatus,
  DeviceCategory,
  DeviceGroup,
  DeviceRecord,
  HistoryScan,
  InternetAccessState,
  ScanSource,
  ScannedDevice,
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
}

// ---------------------------------------------------------------------------
// Groups (Phase 1: IP-keyed memberships; Phase 2 re-keys onto device UUIDs)
// ---------------------------------------------------------------------------

export class GroupRepo {
  constructor(private readonly db: Database) {}

  listGroups(): DeviceGroup[] {
    const groups = this.db.query("SELECT id, name FROM device_groups ORDER BY name").all() as Array<{
      id: string;
      name: string;
    }>;
    const members = this.db
      .query("SELECT group_id, ip FROM device_group_members ORDER BY added_at")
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

  /** Additive-only: re-adding an existing member is not an error, just a no-op. */
  addMember(groupId: string, ip: string): boolean {
    const result = this.db
      .query("INSERT OR IGNORE INTO device_group_members (group_id, ip, added_at) VALUES (?, ?, ?)")
      .run(groupId, ip, nowIso());
    return result.changes > 0;
  }

  removeMember(groupId: string, ip: string): boolean {
    return this.db
      .query("DELETE FROM device_group_members WHERE group_id = ? AND ip = ?")
      .run(groupId, ip).changes > 0;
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