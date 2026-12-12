import { Database } from "bun:sqlite";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Opens the authoritative SQLite database with the project-wide pragmas:
 * WAL (readers never block the single writer), foreign keys enforced,
 * a busy timeout so concurrent opens degrade instead of failing, and
 * NORMAL synchronous (durable across process crashes; the power-loss
 * window is the point where WAL+NORMAL trades fsync frequency for speed —
 * an accepted, documented choice for a LAN appliance).
 *
 * The database file holds credentials (session hashes, router config if it
 * ever migrates), so it is chmod 0600 wherever we can set the mode.
 */
export function openDatabase(path: string): Database {
  if (path !== ":memory:") {
    // A fresh install has no data directory yet; creating it here keeps every
    // caller (server startup, tests, future tools) from tripping over a
    // missing parent.
    mkdirSync(dirname(path), { recursive: true });
  }
  const db = new Database(path);
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA foreign_keys = ON");
  db.exec("PRAGMA busy_timeout = 5000");
  db.exec("PRAGMA synchronous = NORMAL");
  if (path !== ":memory:") {
    try {
      chmodSync(path, 0o600);
    } catch {
      // Odd filesystems may not support mode bits; the data is still local.
    }
  }
  return db;
}

/** Current UTC timestamp in the wire format used across the schema. */
export function nowIso(): string {
  return new Date().toISOString();
}