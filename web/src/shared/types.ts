/**
 * Domain types shared by the Bun backend, its tests and the browser bundle.
 * Everything that crosses the wire is described here so server and frontend
 * can never drift apart silently.
 */

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

/**
 * Device categories an operator can assign. `unknown` is the honest default
 * for anything the registry has not observed enough to classify. This list
 * is the single source of truth: the SQLite CHECK constraint (migration
 * 004), the API validation (zod), the importer, and the UI pickers all
 * derive from it — widening it means updating the CHECK in the same commit.
 */
export const DEVICE_CATEGORIES = [
  "computer",
  "smartphone",
  "tablet",
  "printer",
  "iot",
  "router",
  "network",
  "server",
  "nas",
  "camera",
  "media",
  "game_console",
  "unknown",
] as const;

export type DeviceCategory = (typeof DEVICE_CATEGORIES)[number];

/**
 * Internet-access state as reported by the router integration. `unknown`
 * means "no source of truth connected" — never assume a device is online or
 * blocked without evidence (spec: distinguish measured from unavailable).
 */
export type InternetAccessState = "unknown" | "online" | "blocked";

/** Connection state derived from live scans. */
export type ConnectionStatus = "online" | "offline" | "never_seen";

export interface DeviceRecord {
  /**
   * IPv4 address — the natural key the UI and API speak. Not the permanent
   * identity: since the Phase 2 identity model (commit J) the device's UUID
   * is permanent and this address is an observation that DHCP can move.
   */
  ip: string;
  hostname?: string | null;
  mac?: string | null;
  /** Vendor guess from a MAC OUI table; heuristic, always labelled in UI. */
  vendor?: string | null;
  /**
   * True when the MAC carries the IEEE locally-administered bit — the
   * hallmark of randomized/private MACs (also set on VMs and some enterprise
   * gear; a strong signal, never proof). Undefined when no MAC is known:
   * the field makes no claim either way. Identity resolution must never
   * merge two devices on such a MAC alone.
   */
  macLocal?: boolean;
  /**
   * True when the resolver has flagged this row's identity as contested:
   * another row claims the same MAC, or a MAC observation could not be
   * attributed safely. A flag, never a verdict — nothing merges or deletes
   * while it is set, and only an operator clears it. Undefined on records
   * that never went through the DB mapping (defaults to not flagged).
   */
  identityAmbiguous?: boolean;
  /** Admin-assigned display name (overrides nothing else; purely additive). */
  name?: string | null;
  category: DeviceCategory;
  trusted: boolean;
  firstSeen: string;
  lastSeen: string;
  reachable: boolean;
  connectionStatus: ConnectionStatus;
  internetAccess: InternetAccessState;
  /** Set when the router reports a block, or after a local block succeeded. */
  blockReason?: string | null;
  /** Open TCP ports found by an explicit port scan of this device, if any. */
  openPorts?: number[] | null;
  lastScanSubnet?: string | null;
}

/** Per-device shape a discovery sweep reports (Rust CLI or engine). */
export interface ScannedDevice {
  ip: string;
  hostname?: string | null;
  mac?: string | null;
  /**
   * IEEE OUI registrant when the sweep's source resolved one (the engine
   * ships the full registry; the CLI never sets this). A heuristic — the UI
   * labels it as such. Absent means "not resolved", not "no vendor exists".
   */
  vendor?: string | null;
}

/** Kinds of identity mutation recorded in the device_events log (commit J). */
export type DeviceEventKind = "ip_changed" | "mac_changed" | "hostname_changed" | "ambiguity_detected" | "ambiguity_cleared";

/** One entry of the append-only identity change log; evidence is the JSON payload. */
export interface DeviceEvent {
  id: number;
  deviceId: string;
  kind: DeviceEventKind;
  evidence: Record<string, unknown>;
  at: string;
}

/** One row of device_identities: a single observed value of a permanent identity. */
export interface DeviceIdentityObservation {
  kind: IdentityKind;
  value: string;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  observationSource: ObservationSource;
}

/**
 * Response of GET /api/devices/:ip/identity (commit N): everything the
 * platform knows about one device's identity — the current record, its
 * permanent UUID, the observation log, and the append-only mutation
 * history. This is the device dashboard's detail surface.
 */
export interface DeviceIdentityDetail {
  device: DeviceRecord;
  /**
   * The permanent UUID. Null only when there is no durable backing (a
   * purely in-memory store); identities and events are then empty —
   * an honest absence, not an error.
   */
  deviceId: string | null;
  identities: DeviceIdentityObservation[];
  events: DeviceEvent[];
}

/** Observation kinds stored in device_identities (commit J). */
export type IdentityKind = "ip" | "mac" | "hostname";

/** Where an identity observation came from. */
export type ObservationSource = "scan" | "router" | "backfill" | "manual";

/** Result of merging one scan into the device store (drives live events). */
export interface ScanMergeReport {
  subnet: string;
  scannedAt: string;
  total: number;
  added: ScannedDevice[];
  newlyReachable: string[];
  wentOffline: string[];
  changedFields: string[];
  /** Unknown-device alerts this sweep raised (commit M); empty when none. */
  alerts: AlertRecord[];
}

// ---------------------------------------------------------------------------
// Alerts (commit M, lightweight): surfaced once per unknown device. The
// full evidence/confidence/ack model is Phase 5 work (audit §19); this is
// the honest minimum — one open alert per unclassified, untrusted device,
// dismissed directly or by classifying/trusting it. Dismissal is sticky.
// ---------------------------------------------------------------------------

/** Alert vocabulary; Phase 5 widens this alongside the security detectors. */
export type AlertKind = "unknown_device";

export type AlertStatus = "open" | "dismissed";

export interface AlertRecord {
  id: number;
  kind: AlertKind;
  /** The permanent device UUID the alert is about (never an IP — see below). */
  deviceId: string;
  /**
   * The device's current IPv4 address, resolved by joining devices at read
   * time. Alerts are keyed by UUID, so a DHCP move never leaves an alert
   * pointing at a stale address.
   */
  deviceIp: string;
  /** Human-readable evidence snapshot taken when the alert was raised. */
  message: string;
  status: AlertStatus;
  createdAt: string;
  dismissedAt: string | null;
}

// ---------------------------------------------------------------------------
// Host network information (Rust `info --json`)
// ---------------------------------------------------------------------------

export interface NetworkInterface {
  name: string;
  address: string;
  netmask?: string | null;
}

export interface NetworkInfo {
  localIp?: string | null;
  gateway?: { address: string; interface: string } | null;
  interfaces: NetworkInterface[];
}

// ---------------------------------------------------------------------------
// Rust CLI results (shapes produced by `--json` flags)
// ---------------------------------------------------------------------------

export interface DiscoverResult {
  subnet: string;
  scanned_at: string;
  device_count: number;
  devices: Array<{
    ip: string;
    hostname?: string | null;
    mac?: string | null;
    vendor?: string | null;
    mac_local?: boolean;
  }>;
  changes_since_previous_scan?: { added: string[]; removed: string[] } | null;
}

export interface PortScanRequest {
  host: string;
  ports: number[];
  timeoutSeconds?: number;
}

export interface PortScanResult {
  host: string;
  timeout_seconds: number;
  duration_ms: number;
  open_count: number;
  results: Array<{ port: number; open: boolean }>;
}

// ---------------------------------------------------------------------------
// History (mirrors the Rust history.json document)
// ---------------------------------------------------------------------------

/** Who performed a discovery sweep, recorded with every history entry. */
export type ScanSource = "cli" | "engine" | "scheduled";

export interface HistoryScan {
  timestamp: string;
  subnet: string;
  devices: ScannedDevice[];
}

export interface HistoryDocument {
  scans: HistoryScan[];
}

// ---------------------------------------------------------------------------
// Watch / monitoring
// ---------------------------------------------------------------------------

export type WatchPhase = "stopped" | "running" | "paused";

export interface WatchStatus {
  phase: WatchPhase;
  subnet?: string | null;
  intervalSeconds?: number;
  timeoutSeconds?: number;
  lastScanAt?: string | null;
  lastError?: string | null;
}

// ---------------------------------------------------------------------------
// Device management (inventory overlay, groups, schedules)
// ---------------------------------------------------------------------------

export interface DeviceOverlay {
  name?: string;
  category?: DeviceCategory;
  trusted?: boolean;
}

/**
 * A well-known port → service-name seed (migration 004), used to label open
 * ports in the UI. Labels only: a matching port is a hint for the operator,
 * never proof of what actually runs there, and seeds never categorize a
 * device by themselves.
 */
export interface ServiceSeed {
  port: number;
  protocol: "tcp" | "udp";
  name: string;
  description: string;
}

export type DeviceGroup = { id: string; name: string; memberIps: string[] };

export interface ScheduledAction {
  id: string;
  ip: string;
  action: "block" | "unblock";
  /** Epoch ms at which the action fires. */
  atMs: number;
  createdAt: string;
}

// ---------------------------------------------------------------------------
// Router integration
// ---------------------------------------------------------------------------

/**
 * Capability flags — every control operation first checks its capability and
 * returns an explicit "unavailable" result instead of pretending success when
 * the connected router/AP does not support it.
 */
export interface RouterCapabilities {
  clients: boolean;
  trafficStats: boolean;
  internetControl: boolean;
  bandwidthLimit: boolean;
}

export interface RouterClientInfo {
  ip?: string | null;
  mac?: string | null;
  name?: string | null;
  online?: boolean | null;
  /** Connection medium as reported by the router, e.g. "wired"/"wireless"; null when unknown. */
  connection?: string | null;
}

export interface TrafficSample {
  clientId?: string | null;
  receivedBytes: number;
  sentBytes: number;
  timestamp: string;
}

export type RouterProviderId = "openwrt" | "tplink";

export interface RouterConfig {
  provider: RouterProviderId;
  baseUrl: string;
  username: string;
  password?: string;
  /**
   * Write-side router control is opt-in for every provider that can change
   * configuration (OpenWrt firewall rules, TP-Link access-control/blacklist
   * entries): misused writes can lock an administrator out of the device, so
   * it must be explicitly enabled by the operator who owns that risk. Reads
   * and client discovery are unaffected by this flag.
   */
  enableFirewallControl?: boolean;
}

// ---------------------------------------------------------------------------
// Router diagnostics (TP-Link milestone report + provider-wide shape)
// ---------------------------------------------------------------------------

/**
 * Honest per-probe outcome. `needs_testing` means the endpoint exists but its
 * exact response shape or effect has not been verified on this hardware yet —
 * operations depending on it stay disabled until an operator confirms them.
 */
export type DiagnosticStatus = "verified" | "needs_testing" | "unsupported" | "error";

export interface DiagnosticCheck {
  id: string;
  label: string;
  status: DiagnosticStatus;
  /** Human-readable evidence or failure reason (never contains credentials). */
  detail?: string | null;
  httpStatus?: number | null;
  durationMs?: number;
  /** True when the probe required an authenticated session. */
  requiresAuth?: boolean;
}

export interface RouterFingerprint {
  model?: string | null;
  hardwareVersion?: string | null;
  firmwareVersion?: string | null;
  uiType?: string | null;
}

export interface RouterDiagnosticsReport {
  generatedAt: string;
  providerId: string;
  baseUrl: string;
  authenticated: boolean;
  fingerprint?: RouterFingerprint | null;
  checks: DiagnosticCheck[];
  summary: { verified: number; needsTesting: number; unsupported: number; errors: number };
  /** Operational notes the UI should surface verbatim. */
  notes?: string[];
}

/** Credential-free view of the stored router configuration (never secrets). */
export interface RouterConfigView {
  provider: RouterConfig["provider"];
  baseUrl: string;
  username: string;
  enableFirewallControl: boolean;
  hasPassword: boolean;
}

export interface RouterStatus {
  configured: boolean;
  providerId?: string | null;
  connected: boolean;
  reachable: boolean;
  capabilities?: RouterCapabilities | null;
  message?: string | null;
  lastCheckedAt?: string | null;
  /** Included in every status report (REST + SSE) so live updates never
      leave the connection form without its config context. */
  config?: RouterConfigView | null;
}

// ---------------------------------------------------------------------------
// Audit + auth + SSE
// ---------------------------------------------------------------------------

export interface AuditEntry {
  timestamp: string;
  actor: string;
  action: string;
  target?: { ip: string; name?: string } | null;
  detail: string;
  result: "ok" | "error";
  error?: string | null;
}

/** Roles gate what an authenticated caller may do (see routes/context.ts). */
export type UserRole = "admin" | "operator" | "viewer";

export interface LoginResponse {
  token: string;
  expiresAtMs: number;
  username: string;
  role: UserRole;
}

export interface ControlEventPayload {
  ip: string;
  action: "block" | "unblock" | "schedule";
  state?: InternetAccessState;
  reason?: string | null;
  ok: boolean;
}

export type ServerEvent =
  | { type: "scan"; payload: ScanMergeReport }
  | { type: "watch_state"; payload: WatchStatus }
  | { type: "audit"; payload: AuditEntry }
  | { type: "router_status"; payload: RouterStatus }
  | { type: "control"; payload: ControlEventPayload }
  | { type: "inventory_changed" }
  // An alert changed state (raised alerts also ride the scan report); the
  // full record lets every client upsert by id without a refetch.
  | { type: "alert_updated"; payload: AlertRecord };

/** Errors carry a machine-readable code so the frontend can react to them. */
export type ApiErrorCode =
  | "bad_request"
  | "unauthorized"
  | "forbidden"
  // Router-side credential gap (e.g. TP-Link needs its admin password).
  // Distinct from "unauthorized" so clients never mistake it for a
  // dashboard session expiry and sign the operator out.
  | "router_auth_required"
  | "not_found"
  | "conflict"
  | "unsupported_operation"
  | "router_unreachable"
  // The engine command API is not configured or not answering (503).
  | "engine_unreachable"
  | "internal";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: ApiErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}