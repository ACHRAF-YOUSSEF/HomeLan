import { resolve } from "node:path";

/**
 * Where per-instance runtime data (audit, schedules, router config, SQLite)
 * lives. Overridable so tests and multi-instance setups never share (or
 * contaminate) one another's state.
 */
export const DATA_DIR = resolve(process.env["PORTWATCH_DATA_DIR"] ?? resolve(import.meta.dir, "..", "..", "..", "data"));

export interface AppConfig {
  dataDir: string;
  port: number;
  adminPassword: string;
  adminPasswordGenerated: boolean;
  /** IPs that may never be blocked, regardless of provider support. */
  protectedIps: Set<string>;
  /** Engine command API base URL (HOMELAN_ENGINE_URL); null when unset. */
  engineUrl: string | null;
  /** Engine bearer token (HOMELAN_ENGINE_TOKEN); null when unset. */
  engineToken: string | null;
  /**
   * Retention window (days) for the local DNS query-log mirror
   * (HOMELAN_DNS_QUERY_RETENTION_DAYS). The DNS instance's own retention is
   * never touched; this only prunes Homelan's mirror.
   */
  dnsQueryRetentionDays: number;
  /**
   * Interval (seconds) between automatic DNS policy reconciliations
   * (HOMELAN_DNS_POLICY_SYNC_INTERVAL_SECONDS). The timer no-ops unless a
   * DNS instance is configured AND write control is enabled; the manual
   * sync endpoint is never gated.
   */
  dnsPolicySyncIntervalSeconds: number;
  /**
   * Retention window (days) for the local traffic-flow mirror
   * (HOMELAN_FLOW_RETENTION_DAYS). The engine holds its aggregates in
   * memory only; this prunes the dashboard-side mirror, never the engine.
   */
  flowRetentionDays: number;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isValidIPv4(value: string): boolean {
  if (!IPV4_RE.test(value)) return false;
  return value.split(".").every((part) => Number(part) <= 255);
}

/**
 * Reads configuration from the environment. No secrets are ever hardcoded:
 * the admin password comes from PORTWATCH_ADMIN_PASSWORD or is generated
 * for a fresh database and handed off in a private file.
 */
export function loadConfig(): AppConfig {
  const configured = process.env["PORTWATCH_ADMIN_PASSWORD"];
  const envPassword = configured?.trim() ? configured : undefined;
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
    dataDir: DATA_DIR,
    port: Number(process.env["PORT"] ?? 3000),
    adminPassword,
    adminPasswordGenerated,
    protectedIps,
    engineUrl: process.env["HOMELAN_ENGINE_URL"]?.trim() || null,
    engineToken: process.env["HOMELAN_ENGINE_TOKEN"]?.trim() || null,
    dnsQueryRetentionDays: positiveInt(process.env["HOMELAN_DNS_QUERY_RETENTION_DAYS"], 30),
    dnsPolicySyncIntervalSeconds: positiveInt(process.env["HOMELAN_DNS_POLICY_SYNC_INTERVAL_SECONDS"], 60),
    flowRetentionDays: positiveInt(process.env["HOMELAN_FLOW_RETENTION_DAYS"], 30),
  };
}

/** Parses a positive integer env override, falling back when absent/invalid. */
function positiveInt(raw: string | undefined, fallback: number): number {
  const value = Number(raw);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}
