import type { Database } from "bun:sqlite";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** A numbered migration file: `NNN_name.sql`, applied in version order. */
export interface Migration {
  version: number;
  name: string;
  sql: string;
}

/** Location of the bundled migrations (src/db/migrations), relative to this module. */
export const BUNDLED_MIGRATIONS_DIR = join(import.meta.dir, "migrations");

const MIGRATION_FILE_RE = /^(\d{3})_([a-z0-9_]+)\.sql$/;

/** Loads and sorts every migration file in `dir` by version number. */
export function loadMigrations(dir: string): Migration[] {
  const migrations: Migration[] = [];
  for (const file of readdirSync(dir)) {
    const match = MIGRATION_FILE_RE.exec(file);
    if (!match) continue;
    migrations.push({
      version: Number(match[1]),
      name: match[2],
      sql: readFileSync(join(dir, file), "utf8"),
    });
  }
  migrations.sort((a, b) => a.version - b.version);
  // Gaps or duplicates in the version sequence would make the ledger lie.
  for (let i = 0; i < migrations.length; i++) {
    if (migrations[i].version !== i + 1) {
      throw new Error(`migration sequence is broken at index ${i}: found version ${migrations[i].version}, expected ${i + 1}`);
    }
  }
  return migrations;
}

/**
 * Applies every not-yet-applied migration, each inside its own transaction
 * and recorded in `schema_migrations`. Re-running is a no-op, so startup can
 * call this unconditionally. Returns how many migrations were applied.
 */
export function runMigrations(db: Database, dir: string): number {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  const applied = new Set(
    (db.query("SELECT version FROM schema_migrations").all() as Array<{ version: number }>).map((row) => row.version),
  );

  let appliedCount = 0;
  for (const migration of loadMigrations(dir)) {
    if (applied.has(migration.version)) continue;
    const apply = db.transaction(() => {
      db.exec(migration.sql);
      db.query("INSERT INTO schema_migrations (version, name) VALUES (?, ?)").run(migration.version, migration.name);
    });
    apply(); // rolls back entirely if the SQL throws — the ledger never lies
    appliedCount++;
  }
  return appliedCount;
}