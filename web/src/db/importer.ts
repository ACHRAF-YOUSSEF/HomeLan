import { existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { Database } from "bun:sqlite";
import { DEVICE_CATEGORIES, type DeviceCategory, type DeviceGroup, type DeviceOverlay } from "../shared/types";
import { DeviceRepo, GroupRepo, ImportLedger } from "./repos";
import { nowIso } from "./index";

/** What the importer actually did — surfaced in the startup log. */
export interface ImportReport {
  /** Sources imported on this run (already-current sources are skipped). */
  imported: string[];
  auditLines: number;
  overlays: number;
  groups: number;
  /** Devices created as overlay-only placeholders (never seen by a scan). */
  placeholderDevices: number;
  warnings: string[];
}

interface InventoryFile {
  overlays?: Record<string, DeviceOverlay>;
  groups?: DeviceGroup[];
}

// Legacy inventory files only ever carry the original six categories, but
// validating against the full shared list keeps the importer honest if an
// operator hand-edits inventory.json with a newer category.
const CATEGORY_SET: ReadonlySet<string> = new Set(DEVICE_CATEGORIES);

/**
 * One-shot migration of the legacy JSON state into SQLite, run before the
 * server starts serving. Idempotent by construction:
 *
 * - `audit.jsonl` is append-only; the ledger stores the byte offset already
 *   imported, so only newly appended lines are ever inserted (original
 *   timestamps preserved). A file that *shrank* since the last import is
 *   skipped with a warning rather than silently duplicated or lost.
 * - `inventory.json` is whole-file state; the ledger stores its content hash,
 *   so an unchanged file is a no-op. Groups are upserted by id and members
 *   are added additively (removals are never inferred from file absence).
 * - Overlay entries for IPs no device row covers become placeholder devices
 *   (`never_seen`, NULL first/last seen) so operator metadata survives the
 *   migration without fabricating scan evidence.
 *
 * Original files are only ever read — they remain in place as backup.
 *
 * Deliberately NOT imported in Phase 1:
 * - `schedules.json` — its authoritative successor is `policy_assignments`
 *   (Phase 3 policy engine); the block/unblock timer queue stays file-based
 *   until then.
 * - `router.json` — router credentials keep their existing 0600-file home
 *   per the approved decision (secrets stay out of the database).
 */
export function importJsonState(db: Database, dataDir: string): ImportReport {
  const report: ImportReport = { imported: [], auditLines: 0, overlays: 0, groups: 0, placeholderDevices: 0, warnings: [] };

  const ledger = new ImportLedger(db);
  importAuditLog(db, join(dataDir, "audit.jsonl"), ledger, report);
  importInventory(db, join(dataDir, "inventory.json"), ledger, report);

  return report;
}

// ---------------------------------------------------------------------------

function importAuditLog(db: Database, path: string, ledger: ImportLedger, report: ImportReport): void {
  if (!existsSync(path)) return;

  let raw: Buffer;
  try {
    raw = readFileSync(path);
  } catch (error) {
    report.warnings.push(`audit.jsonl unreadable: ${(error as Error).message}`);
    return;
  }

  const previous = ledger.get("audit.jsonl");
  const offset = previous === null ? 0 : Number(previous);
  if (!Number.isInteger(offset) || offset < 0 || offset > raw.length) {
    report.warnings.push(
      `audit.jsonl import offset (${previous}) is invalid for a ${raw.length}-byte file; skipping — review manually before re-running`,
    );
    return;
  }

  const slice = raw.subarray(offset).toString("utf8");
  // A trailing line without its newline may be a half-written append from a
  // crash: hold it back for the next import instead of inserting garbage.
  const complete = slice.endsWith("\n") ? slice : slice.slice(0, slice.lastIndexOf("\n") + 1);
  if (complete.length === 0) {
    if (previous === null) ledger.set("audit.jsonl", String(raw.length)); // brand-new empty file
    return;
  }

  const insert = db.query(
    "INSERT INTO audit_logs (timestamp, actor, action, target, detail, result, error) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  let imported = 0;
  for (const line of complete.split("\n")) {
    if (line.trim() === "") continue;
    let entry: Record<string, unknown>;
    try {
      entry = JSON.parse(line) as Record<string, unknown>;
    } catch {
      report.warnings.push("audit.jsonl contained a corrupt line; skipped it");
      continue;
    }
    if (
      typeof entry["timestamp"] !== "string" ||
      typeof entry["actor"] !== "string" ||
      typeof entry["action"] !== "string" ||
      typeof entry["detail"] !== "string" ||
      (entry["result"] !== "ok" && entry["result"] !== "error")
    ) {
      report.warnings.push("audit.jsonl contained a malformed line; skipped it");
      continue;
    }
    insert.run(
      entry["timestamp"],
      entry["actor"],
      entry["action"],
      entry["target"] && typeof entry["target"] === "object" ? JSON.stringify(entry["target"]) : null,
      entry["detail"],
      entry["result"],
      typeof entry["error"] === "string" ? entry["error"] : null,
    );
    imported++;
  }

  ledger.set("audit.jsonl", String(offset + Buffer.byteLength(complete, "utf8")));
  if (imported > 0) {
    report.imported.push("audit.jsonl");
    report.auditLines += imported;
  }
}

function importInventory(db: Database, path: string, ledger: ImportLedger, report: ImportReport): void {
  if (!existsSync(path)) return;

  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (error) {
    report.warnings.push(`inventory.json unreadable: ${(error as Error).message}`);
    return;
  }

  const hash = createHash("sha256").update(raw).digest("hex");
  if (ledger.get("inventory.json") === hash) return; // unchanged since last import

  let file: InventoryFile;
  try {
    file = JSON.parse(raw) as InventoryFile;
  } catch (error) {
    report.warnings.push(`inventory.json corrupt, not imported: ${(error as Error).message}`);
    return; // ledger untouched → retried on next start
  }

  const groups = new GroupRepo(db);
  const devices = new DeviceRepo(db);

  // Overlays first: merge into existing device rows; unknown IPs become placeholder
  // devices so admin metadata is never silently dropped. Groups run second so
  // their memberships attach to these rows — addMember would create a
  // placeholder of its own, but overlay-first keeps placeholder accounting
  // in one place and lets overlays decorate group-member rows.
  const existingIps = new Set(devices.all().map((device) => device.ip));
  for (const [ip, overlay] of Object.entries(file.overlays ?? {})) {
    if (!overlay || typeof overlay !== "object") continue;
    const patch: { name?: string | null; category?: DeviceCategory; trusted?: boolean } = {};
    if (typeof overlay.name === "string" && overlay.name.trim() !== "") patch.name = overlay.name;
    if (typeof overlay.category === "string" && CATEGORY_SET.has(overlay.category)) patch.category = overlay.category as DeviceCategory;
    if (typeof overlay.trusted === "boolean") patch.trusted = overlay.trusted;

    if (existingIps.has(ip)) {
      devices.setAdminFields(ip, patch);
    } else {
      devices.insert({
        ip,
        hostname: null,
        mac: null,
        vendor: null,
        name: patch.name ?? null,
        category: patch.category ?? "unknown",
        trusted: patch.trusted ?? false,
        firstSeen: "", // NULL in the DB: no scan evidence, never fabricated
        lastSeen: "",
        reachable: false,
        connectionStatus: "never_seen",
        internetAccess: "unknown",
        blockReason: null,
        openPorts: null,
        lastScanSubnet: null,
      });
      existingIps.add(ip);
      report.placeholderDevices++;
    }
    report.overlays++;
  }

  // Groups: upsert by id; members added additively (never removed by absence).
  for (const group of file.groups ?? []) {
    if (!group || typeof group.id !== "string" || typeof group.name !== "string") continue;
    if (!groups.hasGroup(group.id)) {
      groups.createGroup(group.id, group.name);
      report.groups++;
    }
    for (const ip of Array.isArray(group.memberIps) ? group.memberIps : []) {
      if (typeof ip === "string" && ip.trim() !== "") groups.addMember(group.id, ip.trim());
    }
  }

  ledger.set("inventory.json", hash);
  if (report.overlays > 0 || report.groups > 0) report.imported.push("inventory.json");
}