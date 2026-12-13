/**
 * Domain types shared by the Bun backend, its tests and the browser bundle.
 * Everything that crosses the wire is described here so server and frontend
 * can never drift apart silently.
 */

import type { OfficeRoleSuggestion, OfficeServiceHint } from "./office-services";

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
   * The permanent UUID identity (devices.id). Set when the record comes from
   * the database; observation-layer constructors (scan merges) do not have
   * one and leave it undefined. Policy assignment targets reference this id.
   */
  id?: string | null;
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
// Alerts (model v2, commit W): unknown-device alerts (commit M) plus the
// security-center detector vocabulary (Phase 5). Alerts are keyed by device
// UUID where a device exists — never by IP, which is an observation; the
// device_id is nullable because a detector finding (a DNS anomaly, a
// suspicious service) can legitimately be about a client with no device row.
// target_label is the always-present human-readable subject.
//
// Honesty invariants carried structurally (audit §14.8):
//   * confidence is set by heuristic detectors and NULL for deterministic
//     kinds — a heuristic finding cannot be stored without a label;
//   * evidence_json carries the structured proof the detector saw, so an
//     alert is never just an assertion.
// ---------------------------------------------------------------------------

/** Alert vocabulary; widened in commit W alongside the security detectors. */
export type AlertKind =
  | "unknown_device"
  | "ip_conflict"
  | "arp_anomaly"
  | "rogue_dhcp"
  | "dns_anomaly"
  | "suspicious_service";

export type AlertStatus = "open" | "acknowledged" | "dismissed";

/** Confidence labels heuristic findings carry; NULL = deterministic fact. */
export type AlertConfidence = "low" | "medium" | "high";

export interface AlertRecord {
  id: number;
  kind: AlertKind;
  /** The permanent device UUID, or null for device-less findings. */
  deviceId: string | null;
  /** The device's current IP (join-resolved, never stale); null without a device row. */
  deviceIp: string | null;
  /** Human-readable subject — always present, even without a device row. */
  targetLabel: string;
  /** Human-readable evidence snapshot taken when the alert was raised. */
  message: string;
  /** Heuristic confidence; null for deterministic kinds (e.g. unknown_device). */
  confidence: AlertConfidence | null;
  /** Which detector raised this (discovery for the legacy unknown-device path). */
  detector: string;
  /** Structured proof the detector saw, parsed from evidence_json. */
  evidence: Record<string, unknown> | null;
  /** Stable dedup key (detector-defined); null for legacy rows raised
   *  before the dedup model (migration 009). */
  dedupKey: string | null;
  status: AlertStatus;
  createdAt: string;
  acknowledgedAt: string | null;
  dismissedAt: string | null;
}

// ---------------------------------------------------------------------------
// Announcements (Phase 6, commit AA — migration 011)
// ---------------------------------------------------------------------------

/**
 * Who an announcement is addressed to. "all" is the default; the server
 * filters reads by the caller's role, so a targeted note is never handed to
 * users it was not addressed to.
 */
export type AnnouncementAudience = "all" | UserRole;

export interface AnnouncementRecord {
  id: string;
  title: string;
  body: string;
  /** Parsed from audience_json; always contains at least one entry. */
  audience: AnnouncementAudience[];
  author: string;
  createdAt: string;
  /** NULL = never expires; past this timestamp the record leaves reads. */
  expiresAt: string | null;
}

/** Body contract for POST /api(/v1)/announcements (validated in v1.ts). */
export interface AnnouncementInput {
  title: string;
  body: string;
  audience?: AnnouncementAudience[];
  /** ISO-8601 timestamp or null/absent for "never expires". */
  expiresAt?: string | null;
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
// Office probe (Phase 6, commit AB)
// ---------------------------------------------------------------------------

/**
 * One probed host in an office probe result. `openPorts`/`hints`/`roles`
 * are evidence-backed suggestions only — an open port is never proof of
 * what runs there, and nothing here ever changes a device's category.
 * `error` is set when the engine call for this host failed; a host with an
 * error has no observations, honest zeros.
 */
export interface OfficeProbeHostResult {
  host: string;
  openPorts: number[];
  hints: OfficeServiceHint[];
  roles: OfficeRoleSuggestion[];
  /** Whether the open-port evidence landed on a device row. */
  persisted: boolean;
  /** Why evidence did not persist, when it did not (hostname targets, etc.). */
  persistNote: string | null;
  error: string | null;
}

export interface OfficeProbeResult {
  /** Where the target list came from: explicit hosts, or known devices. */
  targetMode: "explicit" | "known-devices";
  targetCount: number;
  /** True when known devices exceeded the probe cap and were truncated. */
  truncated: boolean;
  /** The preset that was scanned — the response never hides its own scope. */
  presetPorts: number[];
  hosts: OfficeProbeHostResult[];
}

/**
 * One office resource (Phase 6, commit AC): a device whose open ports
 * intersect the office preset, with the suggestions those ports evidence.
 * Derived at read time from the registry — nothing here is stored as a
 * categorization, and `category` is shown exactly as the operator left it.
 */
export interface OfficeResource {
  ip: string;
  hostname: string | null;
  name: string | null;
  category: DeviceCategory;
  trusted: boolean;
  /** Aggregated role suggestions with their evidence ports (never auto-applied). */
  roles: OfficeRoleSuggestion[];
  /** Per-port hints for the open office ports. */
  hints: OfficeServiceHint[];
  /** The device's open ports that fall inside the office preset. */
  officePorts: number[];
  lastSeen: string;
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
  /**
   * Curated risk flag (migration 010): this service's exposure on the LAN
   * is worth a suspicious-service alert. A hint for the detector, never
   * proof of what runs on the port.
   */
  suspicious: boolean;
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
// Router write path (Phase 6 commit AD): the staged, audited workflow
// (preview → approve → apply → verify → rollback) required by audit §17.3.
// ---------------------------------------------------------------------------

/** Honest state of every precondition for a router write. */
export interface RouterWriteGateState {
  /** Provider-level opt-in (RouterConfig.enableFirewallControl), default off. */
  firewallControl: boolean;
  /** An authenticated, error-free diagnostics run happened this session. */
  diagnosticsVerified: boolean;
  /** True only when every precondition holds — writes are refused otherwise. */
  ready: boolean;
  /** Explicit reasons a write is not (yet) allowed; empty when ready. */
  reasons: string[];
  provider: string | null;
  /** When the retained diagnostics run happened, if any. */
  diagnosticsAt: string | null;
}

/** What a staged change would do — returned before anything is executed. */
export interface RouterWritePreview {
  token: string;
  expiresAt: string;
  ip: string;
  device: { name: string | null; mac: string | null; category: string };
  action: "block" | "unblock";
  /** The planned change, stated in prose before any of it happens. */
  plannedChange: string;
  gate: RouterWriteGateState;
  /** Reasons the change cannot be applied yet (mirror of gate.reasons). */
  warnings: string[];
}

/** Outcome of an applied change, including verification and rollback. */
export interface RouterWriteApplyResult {
  /** True only when the control plane executed the change. */
  executed: boolean;
  /** Error text when executed is false; null otherwise. */
  error: string | null;
  /** True/false from read-back; null when the provider has no read-back —
      never a claimed success without evidence. */
  verified: boolean | null;
  verifyDetail: string;
  rollback: "none" | "attempted" | "ok" | "failed" | "unavailable";
  rollbackDetail: string;
}

// ---------------------------------------------------------------------------
// DNS integration (Phase 3)
// ---------------------------------------------------------------------------

/**
 * Capability flags — each one is *detected* against the connected instance
 * (a 404/405 means the instance does not serve that subsystem). Operations
 * first check their capability and answer with an explicit "unsupported"
 * result instead of pretending success.
 */
export interface DnsCapabilities {
  queryLog: boolean;
  clients: boolean;
  filtering: boolean;
  rewrites: boolean;
  accessList: boolean;
  blockedServices: boolean;
  stats: boolean;
}

export type DnsProviderId = "adguard";

export interface DnsConfig {
  provider: DnsProviderId;
  baseUrl: string;
  username: string;
  password?: string;
  /**
   * Write-side DNS control is opt-in for every provider: blocklist edits,
   * client changes, rule rewrites, and access-list rewrites can lock
   * legitimate clients out of the network, so the operator must explicitly
   * enable them. Reads, query-log ingestion, and status are unaffected.
   */
  enableWriteControl?: boolean;
}

/** Credential-free view of the stored DNS configuration (never secrets). */
export interface DnsConfigView {
  provider: DnsConfig["provider"];
  baseUrl: string;
  username: string;
  enableWriteControl: boolean;
  hasPassword: boolean;
}

/** Server status as reported by the DNS instance (version, protection). */
export interface DnsServerStatus {
  version: string;
  protectionEnabled: boolean;
  running: boolean;
  dnsPort: number | null;
  httpPort: number | null;
  startTime: string | null;
  /** Protection-disabled countdown in ms; null when protection is on. */
  protectionDisabledDurationMs: number | null;
}

export interface DnsStatus {
  configured: boolean;
  providerId?: string | null;
  connected: boolean;
  reachable: boolean;
  capabilities?: DnsCapabilities | null;
  message?: string | null;
  lastCheckedAt?: string | null;
  /** Server status captured at connect time (version, protection state). */
  server?: DnsServerStatus | null;
  config?: DnsConfigView | null;
}

/** One DNS query as read from the provider's query log. */
export interface DnsQueryEntry {
  time: string;
  /** Client IP as seen by the DNS server. */
  client: string;
  /** Matched persistent-client name; null when the client is unmatched. */
  clientName: string | null;
  proto: string | null;
  question: { name: string; type: string; class: string };
  /** DNS answer status code (OK, NOERROR, NXDOMAIN, ...). */
  status: string;
  /** Why the query got its answer (FilteredBlackList, Rewrite, ...). */
  reason: string;
  answers: string[];
  cached: boolean;
  elapsedMs: number;
  /** Upstream that answered; null for locally-answered queries. */
  upstream: string | null;
  /** Rules that decided this query (filter-list id + rule text). */
  rules: Array<{ filterListId: number; text: string }>;
  answerDnssec: string | null;
}

/**
 * Per-client DNS coverage for one window (audit §16.6): who is *actually*
 * sending queries to the DNS instance, aggregated from Homelan's own query
 * mirror — never a live probe. A device missing from this list did not use
 * Homelan's DNS in the window at all (DoH, VPN, a hardcoded resolver, or no
 * DNS configured), so no DNS policy can reach it. That absence is the honest
 * coverage signal, never a claim about the device's health.
 */
export interface DnsCoverageEntry {
  clientIp: string;
  /** Most recent instance-side persistent-client label in the window; null when unmatched. */
  clientName: string | null;
  /** Device UUID resolved at ingest time (a snapshot); null when unresolved or deleted. */
  clientDeviceId: string | null;
  queries: number;
  blocked: number;
  firstAt: string;
  lastAt: string;
}

/** Safe-search engine toggles as reported by the DNS instance. */
export interface DnsSafeSearch {
  enabled: boolean;
  bing: boolean;
  duckduckgo: boolean;
  ecosia: boolean;
  google: boolean;
  pixabay: boolean;
  yandex: boolean;
  youtube: boolean;
}

/**
 * A persistent client of the DNS instance. `ids` are IPs or CIDRs —
 * plain-DNS clients are matched by IP; MAC-based matching would require the
 * DNS instance to run DHCP (not the case in the reference deployment).
 */
export interface DnsClientInfo {
  name: string;
  ids: string[];
  tags: string[];
  filteringEnabled: boolean;
  useGlobalSettings: boolean;
  useGlobalBlockedServices: boolean;
  safebrowsingEnabled: boolean;
  parentalEnabled: boolean;
  ignoreQuerylog: boolean;
  ignoreStatistics: boolean;
  upstreams: string[];
  upstreamsCacheEnabled: boolean;
  upstreamsCacheSize: number;
  safeSearch: DnsSafeSearch;
  blockedServices: string[];
  blockedServicesTimeZone: string;
}

/** One blocklist/allowlist entry as reported by the DNS instance. */
export interface DnsFilterListInfo {
  url: string;
  name: string | null;
  enabled: boolean;
  rulesCount: number;
  lastUpdated: string | null;
  id: number | null;
}

export interface DnsFilteringStatus {
  blocklists: DnsFilterListInfo[];
  allowlists: DnsFilterListInfo[];
  /**
   * All user rules on the instance (admission-list style). Homelan's
   * reconciliation owns this slot: it regenerates the full set — including
   * `$client`-scoped policy rules — from its own database on every sync.
   */
  userRules: string[];
  /** Filter auto-update interval **in hours** as configured on the instance. */
  interval: number;
  enabled: boolean;
}

export interface DnsRewrite {
  domain: string;
  answer: string;
  enabled: boolean;
}

export interface DnsRewriteList {
  rewrites: DnsRewrite[];
  /** The rewrite kill switch (separate endpoint on the instance). */
  enabled: boolean;
}

export interface DnsAccessList {
  allowedClients: string[];
  disallowedClients: string[];
  blockedHosts: string[];
}

/** What the DNS instance would do for a host/client right now (check_host). */
export interface DnsCheckResult {
  reason: string;
  rules: Array<{ filterListId: number; text: string }>;
  serviceName: string | null;
  cname: string | null;
  ipAddrs: string[] | null;
}

// ---------------------------------------------------------------------------
// DNS policies (Phase 3, commit Q) — SQLite authoritative, adapters enforce
// ---------------------------------------------------------------------------

/**
 * Policy kinds (audit §12). Only `dns_profile` is enforced today; the other
 * two are reserved by the audit's schema and the API rejects them with an
 * explicit "not implemented" until their engines exist.
 */
export type PolicyKind = "dns_profile" | "schedule" | "restriction";

/**
 * A dns_profile spec: bare domains only. The engine normalizes each entry to
 * AdGuard rule syntax (`||domain^` — matching the domain and all its
 * subdomains) scoped to the assigned client; a domain in both lists is
 * rejected at write time.
 */
export interface DnsProfileSpec {
  blockDomains: string[];
  allowDomains: string[];
}

export interface PolicyAssignmentInput {
  targetType: "device" | "group";
  targetId: string;
  priority: number;
  validFrom?: string | null;
  validUntil?: string | null;
}

export interface PolicyAssignmentRecord {
  policyId: string;
  targetType: "device" | "group";
  targetId: string;
  priority: number;
  validFrom: string | null;
  validUntil: string | null;
}

export interface PolicyRecord {
  id: string;
  kind: PolicyKind;
  name: string;
  /** Parsed spec; only meaningful for `dns_profile` (the only writable kind). */
  spec: DnsProfileSpec;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
  assignments: PolicyAssignmentRecord[];
}

export interface PolicyHistoryRecord {
  id: number;
  policyId: string;
  action: "created" | "updated" | "deleted";
  actor: string;
  /** JSON {before?, after?} payload as stored. */
  diff: unknown | null;
  at: string;
}

export type DnsSyncStatus = "never" | "synced" | "failed" | "skipped";

export interface DnsSyncStateRecord {
  providerId: number;
  /** Policy revision last *successfully* synced (monotonic counter). */
  policyRevision: number;
  lastSyncAt: string | null;
  status: DnsSyncStatus;
  error: string | null;
  /**
   * The exact user rules Homelan last sent to the instance — the ownership
   * guard's reference: rules on the instance that are not in this set were
   * written by someone else and are never clobbered.
   */
  appliedRules: string[];
}

export interface DnsPolicyVerificationFailure {
  clientName: string;
  clientIp: string;
  domain: string;
  expected: "blocked" | "allowed";
  actualReason: string;
}

export interface DnsPolicySyncReport {
  ok: boolean;
  /**
   * synced      — rules+clients written (or already matching) and verified;
   * no_change   — instance already matches policy; nothing written;
   * failed      — a write or verification failed (detail in error/verification);
   * skipped     — no writes possible (write control disabled);
   * refused     — the instance's user-rule slot holds foreign rules;
   * unconfigured — no DNS provider configured (nothing to sync).
   */
  outcome: "synced" | "no_change" | "failed" | "skipped" | "refused" | "unconfigured";
  /** True when rules or client registrations were actually written this run. */
  changed: boolean;
  revision: number;
  rules: number;
  clients: number;
  devices: number;
  /** Assignments whose device/group target no longer exists (skipped, reported). */
  skippedTargets: string[];
  verification: { checked: number; failures: DnsPolicyVerificationFailure[] } | null;
  error: string | null;
}

/** One device's effective enforcement set as the engine computes it (preview). */
export interface DnsPolicyPreviewEntry {
  deviceId: string;
  ip: string;
  deviceName: string | null;
  /** The client name the rules will be scoped to on the instance. */
  clientName: string;
  blockDomains: string[];
  allowDomains: string[];
}

// ---------------------------------------------------------------------------
// Traffic monitoring (Phase 4) — engine capture mirrored into SQLite (commit V)
// ---------------------------------------------------------------------------

/**
 * Engine capture snapshot as exposed by GET /api/traffic/status. Flat
 * snake_case — structurally identical to the engine's own status shape
 * (crates/homelan-engine/src/capture.rs), passed through verbatim so the
 * dashboard never re-words the engine's facts.
 */
export interface TrafficCaptureSnapshot {
  running: boolean;
  interface: string | null;
  started_at: string | null;
  frames_seen: number;
  frames_dropped: number;
  parse_errors: number;
  flows: number;
  flows_evicted: number;
  max_flows: number;
  /** §18 visibility limits, verbatim from the engine — always present. */
  visibility_note: string;
}

/** One capture-source registry row (a status cache, never a log). */
export interface TrafficCaptureSourceInfo {
  kind: string;
  interface: string | null;
  /** Whether the source was active on its last successful poll. */
  active: boolean;
  error: string | null;
  lastSeenAt: string | null;
}

/** The mirror loop's health (FlowIngest.status(), pass-through). */
export interface TrafficMirrorStatus {
  running: boolean;
  lastRunAt: string | null;
  lastError: string | null;
  /** Whether the engine capture was running on the newest observed tick. */
  captureRunning: boolean | null;
  insertedTotal: number;
  lastReport: {
    ok: boolean;
    captureRunning: boolean;
    fetched: number;
    upserted: number;
    pruned: number;
    error: string | null;
  } | null;
}

/** Full GET /api/traffic/status payload. */
export interface TrafficStatus {
  engineConfigured: boolean;
  /** Live engine status when the engine answered this request; null when
   *  unreachable (captureError says why) or unconfigured (never probed). */
  capture: TrafficCaptureSnapshot | null;
  captureError: string | null;
  /** Last-known engine status from the registry cache — a cache for offline
   *  display, never a claim of current capture. */
  lastKnown: TrafficCaptureSnapshot | null;
  lastKnownAt: string | null;
  mirror: TrafficMirrorStatus;
  sources: TrafficCaptureSourceInfo[];
  flowCount: number;
  retentionDays: number;
  /** §18 visibility limits: the engine's wording when known, Homelan's
   *  contract otherwise — the UI always states the limits. */
  visibilityNote: string;
}

/** One mirrored flow row (GET /api/traffic/flows). */
export interface TrafficFlowRow {
  id: number;
  srcIp: string;
  dstIp: string;
  /** Device UUID resolved at ingest time (a snapshot); null when unresolved. */
  srcDeviceId: string | null;
  dstDeviceId: string | null;
  srcPort: number | null;
  dstPort: number | null;
  proto: string;
  /** Port-based guess by the engine; null when unknown — never authoritative. */
  service: string | null;
  bytes: number;
  packets: number;
  firstAt: string;
  lastAt: string;
  captureSource: string;
  direction: string;
}

/** GET /api/traffic/flows payload — the mirror's read side, never a probe. */
export interface TrafficFlowsResponse {
  flows: TrafficFlowRow[];
  count: number;
  visibilityNote: string;
  retentionDays: number;
}

// ---------------------------------------------------------------------------
// Engine anomaly wire shapes (Phase 5, commit X on the Rust side; commit Z
// moved them here so the security API and dashboard share one definition).
// ---------------------------------------------------------------------------

/**
 * One anomaly finding from the engine's capture session. Every finding is
 * a heuristic suspicion carrying a confidence label — the engine never
 * claims a confirmed attack — and the §18 visibility note travels with the
 * response, since what the detectors can see is bounded by what the capture
 * can see.
 */
export interface EngineAnomaly {
  /** Stable dedup key (`ip_conflict:<ip>` / `rogue_dhcp:<ip>`). */
  key: string;
  kind: "ip_conflict" | "rogue_dhcp";
  summary: string;
  detail: string;
  confidence: "low" | "medium" | "high";
  /** RFC3339; `first_at` is when the finding was raised, not first binding. */
  first_at: string;
  last_at: string;
  /** How many times the finding re-fired since `first_at`. */
  count: number;
  evidence: EngineAnomalyEvidence;
}

/**
 * Evidence payloads, keyed by kind: ip_conflict carries {ip, mac_a, mac_b};
 * rogue_dhcp carries {assigned_ip, server_mac_a, server_mac_b, client_mac}.
 * Both carry observed_via ("engine_capture"). Fields are optional because
 * the two kinds carry disjoint sets; readers pick the fields their kind has.
 */
export interface EngineAnomalyEvidence {
  ip?: string;
  mac_a?: string;
  mac_b?: string;
  assigned_ip?: string;
  server_mac_a?: string;
  server_mac_b?: string;
  client_mac?: string;
  observed_via?: string;
}

/** Response envelope of GET /v1/anomalies. */
export interface EngineAnomaliesResponse {
  anomalies: EngineAnomaly[];
  count: number;
  visibility_note: string;
}

// ---------------------------------------------------------------------------
// Security center (Phase 5, commit Z): loop status + anomaly feed.
// ---------------------------------------------------------------------------

/** One detector family's result for a loop tick (mirrors security-loop.ts). */
export interface SecurityEngineSection {
  ok: boolean;
  /** Anomaly findings the engine served this tick. */
  fetched: number;
  raised: number;
  error: string | null;
}

export interface SecurityDnsSection {
  ok: boolean;
  /** Client IPs the heuristic window covered. */
  clients: number;
  findings: number;
  raised: number;
  error: string | null;
}

export interface SecurityServicesSection {
  ok: boolean;
  /** Devices with a recorded open-port list that were checked. */
  checked: number;
  findings: number;
  raised: number;
  error: string | null;
}

/** One security tick's full report; a failing section never blocks others. */
export interface SecurityLoopReport {
  ok: boolean;
  /** Alerts raised across all sections this tick. */
  raised: number;
  engine: SecurityEngineSection;
  dns: SecurityDnsSection;
  services: SecurityServicesSection;
}

export interface SecurityLoopStatus {
  running: boolean;
  lastRunAt: string | null;
  /** First error of the newest tick, across sections; null when all ok. */
  lastError: string | null;
  raisedTotal: number;
  lastReport: SecurityLoopReport | null;
}

/** GET /api/v1/security/status payload. */
export interface SecurityStatusResponse {
  loop: SecurityLoopStatus;
  /** False = the engine section never runs; nothing about engine findings
   *  is simulated in that state. */
  engineConfigured: boolean;
  /** §18 visibility limits for what the engine section can see — the same
   *  architectural fact the traffic view states, always in view. */
  visibilityNote: string;
}

/**
 * GET /api/v1/security/anomalies payload: the engine's live anomaly ring,
 * forwarded verbatim. Unconfigured is an honest empty feed (never probed);
 * unreachable surfaces as an error, never as empty-and-silent.
 */
export interface SecurityAnomaliesResponse {
  configured: boolean;
  anomalies: EngineAnomaly[];
  count: number;
  visibilityNote: string;
}

/** POST /api/v1/security/scan payload: one immediate tick's report. */
export interface SecurityScanResponse {
  report: SecurityLoopReport;
}

// ---------------------------------------------------------------------------
// Attendance (Phase 7): ZKTeco terminals — strictly separate from network
// telemetry (audit §12), privacy-constrained (audit §14.6): no biometrics,
// no raw payloads, access-controlled and audited.
// ---------------------------------------------------------------------------

/** Lifecycle state of a registered attendance terminal, as last observed. */
export type AttendanceDeviceStatus = "unknown" | "online" | "offline" | "error";

/**
 * A registered attendance terminal. `model` is what the operator typed —
 * until a provider is identified for it, Homelan has no verified knowledge
 * of the device and says so.
 */
export interface AttendanceDeviceRecord {
  id: string;
  model: string;
  host: string;
  port: number;
  status: AttendanceDeviceStatus;
  createdAt: string;
  updatedAt: string;
}

/**
 * One synced punch record. `recordRef` is a JSON *pointer* (device-local
 * record id + punch time + whatever a provider safely extracts) — audit
 * §14.6 forbids biometric collection and raw-payload retention, so this
 * carries no template, no image, and never the terminal's raw blob.
 */
export interface AttendanceEventRecord {
  id: string;
  deviceId: string;
  recordRef: Record<string, unknown>;
  at: string;
}

/**
 * Honest state of the ZKTeco integration surface. `implemented` is true
 * only when a protocol implementation is actually wired in; while false,
 * `reason` always says why — registration and reads work (the schema and
 * API are real), but no terminal has ever been talked to.
 */
export interface ZKTecoIntegrationStatus {
  provider: "zkteco";
  implemented: boolean;
  reason: string | null;
  deviceCount: number;
  eventCount: number;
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
  // DNS instance connection status; rides the same live-update channel so
  // the DNS view never shows a stale connected/credentials state.
  | { type: "dns_status"; payload: DnsStatus }
  // A DNS policy or its assignments changed, or a sync ran — the payload is
  // omitted: the views refetch (policies are small, and the report is in the
  // sync response itself).
  | { type: "dns_policies_changed" }
  | { type: "control"; payload: ControlEventPayload }
  | { type: "inventory_changed" }
  // An alert changed state (raised alerts also ride the scan report); the
  // full record lets every client upsert by id without a refetch.
  | { type: "alert_updated"; payload: AlertRecord }
  // An announcement was posted or removed — payload omitted: the list is
  // small and every client refetches (same pattern as dns_policies_changed).
  | { type: "announcements_changed" };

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
  // DNS-instance equivalents of the router codes: kept distinct so a provider
  // credential gap is never mistaken for dashboard session expiry.
  | "dns_auth_required"
  | "dns_unreachable"
  // ZKTeco-terminal equivalents (Phase 7): same discipline — a terminal
  // credential gap or absence is never dashboard session expiry.
  | "zkteco_auth_required"
  | "zkteco_unreachable"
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