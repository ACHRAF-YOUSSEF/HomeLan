import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

/**
 * Where per-instance runtime data (inventory, audit, schedules, router
 * config) lives. Overridable so tests and multi-instance setups never share
 * (or contaminate) one another's state.
 */
export const DATA_DIR = resolve(process.env["PORTWATCH_DATA_DIR"] ?? resolve(import.meta.dir, "..", "..", "..", "data"));

/** Candidates for the Rust CLI binary, checked in order; PATH is the fallback. */
function rustBinCandidates(): string[] {
  const candidates = [
    join(DATA_DIR, "..", "target", "debug", "portwatch"),
    join(DATA_DIR, "..", "target", "release", "portwatch"),
    process.env["PORTWATCH_BIN"] ?? "",
    // Built relative to the repository root (web/ is one level below it).
    resolve(import.meta.dir, "..", "..", "..", "..", "target", "debug", "portwatch"),
  ].filter(Boolean);
  for (const c of candidates) if (existsSync(c)) return [c];
  return ["portwatch"]; // rely on PATH; spawn surfaces a clear error if missing
}

export interface AppConfig {
  /** Absolute path to the Rust CLI executable (or bare command name). */
  rustBin: string;
  dataDir: string;
  historyPath: string;
  port: number;
  adminPassword: string;
  adminPasswordGenerated: boolean;
  /** IPs that may never be blocked, regardless of provider support. */
  protectedIps: Set<string>;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isValidIPv4(value: string): boolean {
  if (!IPV4_RE.test(value)) return false;
  return value.split(".").every((part) => Number(part) <= 255);
}

/**
 * Reads configuration from the environment. No secrets are ever hardcoded:
 * the admin password comes from PORTWATCH_ADMIN_PASSWORD or is generated
 * once per start-up and printed to the console log for the operator.
 */
export function loadConfig(): AppConfig {
  const [rustBin] = rustBinCandidates();

  const envPassword = process.env["PORTWATCH_ADMIN_PASSWORD"];
  const adminPasswordGenerated = !envPassword;
  const adminPassword =
    envPassword ??
    Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");

  const protectedIps = new Set(
    (process.env["PORTWATCH_PROTECTED_IPS"] ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(isValidIPv4),
  );

  return {
    rustBin,
    dataDir: DATA_DIR,
    historyPath:
      process.env["PORTWATCH_HISTORY"] ?? join(homedir(), ".local", "share", "portwatch", "history.json"),
    port: Number(process.env["PORT"] ?? 3000),
    adminPassword,
    adminPasswordGenerated,
    protectedIps,
  };
}