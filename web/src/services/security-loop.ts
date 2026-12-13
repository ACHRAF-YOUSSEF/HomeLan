import { nowIso } from "../db/index";
import type { AlertRaiseInput, AlertRepo, DeviceRepo, DnsQueryRepo, ServiceSeedRepo } from "../db/repos";
import type { EngineAnomaliesResponse, EngineAnomalyEvidence } from "./engine-client";
import { evaluateDnsHeuristics, type DnsHeuristicOptions } from "./dns-heuristics";
import type { AlertRecord } from "../shared/types";

/**
 * What the security loop needs from the engine. {@link EngineClient}
 * satisfies this structurally; tests supply a fake so the loop logic is
 * testable without a live engine or CAP_NET_RAW.
 */
export interface SecurityLoopSource {
  readonly configured: boolean;
  anomalies(): Promise<EngineAnomaliesResponse>;
}

export interface SecurityLoopDeps {
  alerts: AlertRepo;
  devices: DeviceRepo;
  dnsQueries: DnsQueryRepo;
  seeds: ServiceSeedRepo;
  /** Notified when a new alert lands; main.ts broadcasts alert_updated so
   *  open dashboards upsert it without a refetch. */
  onAlertRaised?: (alert: AlertRecord) => void;
}

export interface SecurityLoopOptions {
  /** Test hook: shorter poll interval so tests do not wait a full minute. */
  pollIntervalMs?: number;
  /** Rolling window (minutes) the DNS heuristics evaluate. */
  dnsWindowMinutes?: number;
  /** Rows pulled per DNS evaluation (a pathological window stays bounded). */
  windowLimit?: number;
  /**
   * Minimum gap between alerts sharing one dedup key, even across a
   * dismissal. A dismissed condition that genuinely persists re-arms at
   * most once per cooldown — dismissal is respected, but a live suspicion
   * never vanishes silently forever. Engine findings ride the same gate
   * (the engine's own 60 s raise cooldown and the alert repo's live-key
   * dedup handle the live case; this handles the dismissed case).
   */
  raiseCooldownMs?: number;
  /** Pass-through knobs for the DNS heuristics (tests tune thresholds). */
  dns?: DnsHeuristicOptions;
}

/** One detector family's result for a tick; `ok: false` carries `error`. */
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

/**
 * Poll cadence. The engine's anomaly ring is in-memory behind a loopback
 * HTTP API and the DNS/services sections read local SQLite, so a minute is
 * plenty: the alert model dedupes anyway, and finer ticks add nothing the
 * security view shows.
 */
const DEFAULT_POLL_INTERVAL_MS = 60_000;
const DEFAULT_DNS_WINDOW_MINUTES = 15;
const DEFAULT_WINDOW_LIMIT = 5000;
const DEFAULT_RAISE_COOLDOWN_MS = 3_600_000;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The IP an engine anomaly is about: ip_conflict says `ip`, rogue_dhcp
 *  says `assigned_ip`. Null when neither is present (never guessed). */
function anomalyTargetIp(evidence: EngineAnomalyEvidence): string | null {
  if (typeof evidence.ip === "string") return evidence.ip;
  if (typeof evidence.assigned_ip === "string") return evidence.assigned_ip;
  return null;
}

/**
 * The security loop (commit Y): folds detector output into the alert model
 * on a timer. Three independent sections, each self-healing — one failing
 * never blocks the others, and nothing is ever simulated:
 *
 *  * **engine** — GET /v1/anomalies findings (ip_conflict, rogue_dhcp)
 *    become alerts keyed by the engine's own stable key, with the engine's
 *    confidence label and suspicion wording carried through verbatim. The
 *    engine never persists and its ring is per-session; these alerts (in
 *    SQLite) are what survive a restart. No-op while the engine is
 *    unconfigured.
 *  * **dns** — volume / NXDOMAIN-rate / tunneling heuristics over the
 *    dns_queries mirror window (local SQL, always runs). Every finding is
 *    a labeled suspicion (audit §14.8): the detail says what the numbers
 *    do not prove, and no threshold is tuned to cry wolf on a home LAN.
 *  * **services** — devices' recorded open ports (from explicit TCP scans)
 *    joined against the curated suspicious-service flag (migration 010).
 *    A finding is an exposure fact, not evidence of compromise, and
 *    carries no confidence label because the inputs are deterministic:
 *    the scan result and the curation list.
 *
 * Alert raising goes through one gate ({@link SecurityLoop.tryRaise}):
 * the repo's live-key dedup, plus an in-memory per-key cooldown so a
 * dismissed suspicion re-arms at most once per cooldown window instead of
 * the next tick.
 */
export class SecurityLoop {
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private stopped = false;
  private raisedTotal = 0;
  private lastRunAt: string | null = null;
  private lastError: string | null = null;
  private lastReport: SecurityLoopReport | null = null;
  /** Per-dedup-key raise time, for the post-dismissal cooldown. */
  private readonly lastRaisedAt = new Map<string, number>();

  private readonly pollIntervalMs: number;
  private readonly dnsWindowMs: number;
  private readonly windowLimit: number;
  private readonly raiseCooldownMs: number;
  private readonly dnsOptions: DnsHeuristicOptions;

  constructor(
    private readonly source: SecurityLoopSource,
    private readonly deps: SecurityLoopDeps,
    options: SecurityLoopOptions = {},
  ) {
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.dnsWindowMs = (options.dnsWindowMinutes ?? DEFAULT_DNS_WINDOW_MINUTES) * 60_000;
    this.windowLimit = options.windowLimit ?? DEFAULT_WINDOW_LIMIT;
    this.raiseCooldownMs = options.raiseCooldownMs ?? DEFAULT_RAISE_COOLDOWN_MS;
    this.dnsOptions = options.dns ?? {};
  }

  status(): SecurityLoopStatus {
    return {
      running: !this.stopped,
      lastRunAt: this.lastRunAt,
      lastError: this.lastError,
      raisedTotal: this.raisedTotal,
      lastReport: this.lastReport,
    };
  }

  /** Starts the polling loop. Idempotent; a stopped instance stays stopped. */
  start(): void {
    if (this.stopped) return;
    this.scheduleLoop();
  }

  /** Shuts the loop down (SIGTERM path). In-flight fetches finish unwritten. */
  stop(): void {
    this.stopped = true;
    this.generation++;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  /** One security tick, directly callable (tests drive this; the loop just
   *  chains it). Never throws: each section's failures surface in the
   *  report, and a failure in one section never blocks the others. */
  async runOnce(): Promise<SecurityLoopReport> {
    const report: SecurityLoopReport = {
      ok: true,
      raised: 0,
      engine: { ok: true, fetched: 0, raised: 0, error: null },
      dns: { ok: true, clients: 0, findings: 0, raised: 0, error: null },
      services: { ok: true, checked: 0, findings: 0, raised: 0, error: null },
    };
    await this.runEngine(report);
    this.runDns(report);
    this.runServices(report);
    report.ok = report.engine.ok && report.dns.ok && report.services.ok;
    report.raised = report.engine.raised + report.dns.raised + report.services.raised;
    this.lastError = report.engine.error ?? report.dns.error ?? report.services.error;
    this.lastRunAt = nowIso();
    this.lastReport = report;
    return report;
  }

  private scheduleLoop(): void {
    const generation = ++this.generation;
    const loop = async (): Promise<void> => {
      if (this.stopped || generation !== this.generation) return;
      await this.runOnce();
      if (this.stopped || generation !== this.generation) return;
      this.timer = setTimeout(() => void loop(), this.pollIntervalMs);
    };
    void loop();
  }

  // -----------------------------------------------------------------------
  // Engine anomalies → alerts
  // -----------------------------------------------------------------------

  private async runEngine(report: SecurityLoopReport): Promise<void> {
    if (!this.source.configured) return; // stays the default ok/empty section
    try {
      const { anomalies } = await this.source.anomalies();
      const section: SecurityEngineSection = { ok: true, fetched: anomalies.length, raised: 0, error: null };
      const at = nowIso();
      for (const anomaly of anomalies) {
        // Only kinds Homelan's alert vocabulary knows; a kind from a future
        // engine is skipped honestly, never relabeled into a known kind.
        if (anomaly.kind !== "ip_conflict" && anomaly.kind !== "rogue_dhcp") continue;
        const targetIp = anomalyTargetIp(anomaly.evidence);
        if (
          this.tryRaise({
            kind: anomaly.kind,
            // The finding is about a conflict or a rogue reply, not about one
            // device: attributing it to either MAC holder would be a guess.
            // The actors travel in the evidence instead.
            deviceId: null,
            targetLabel: targetIp ?? anomaly.key,
            message: anomaly.summary,
            confidence: anomaly.confidence,
            detector: "engine_anomaly",
            evidence: {
              ...anomaly.evidence,
              detail: anomaly.detail,
              first_at: anomaly.first_at,
              last_at: anomaly.last_at,
              count: anomaly.count,
            },
            dedupKey: anomaly.key,
            at,
          })
        ) {
          section.raised++;
        }
      }
      report.engine = section;
    } catch (error) {
      report.engine = { ok: false, fetched: 0, raised: 0, error: errorMessage(error) };
    }
  }

  // -----------------------------------------------------------------------
  // DNS heuristics over the query mirror
  // -----------------------------------------------------------------------

  private runDns(report: SecurityLoopReport): void {
    try {
      const sinceIso = new Date(Date.now() - this.dnsWindowMs).toISOString();
      const rows = this.deps.dnsQueries.windowRows({ sinceIso, limit: this.windowLimit });
      const findings = evaluateDnsHeuristics(rows, this.dnsOptions);
      const clients = new Set(rows.map((row) => row.clientIp)).size;
      const at = nowIso();
      let raised = 0;
      for (const finding of findings) {
        if (
          this.tryRaise({
            kind: "dns_anomaly",
            // The mirror's ingest-time snapshot when present; a live
            // resolution otherwise (the loop's own ingest time).
            deviceId: finding.clientDeviceId ?? this.deps.devices.idForIp(finding.clientIp) ?? null,
            targetLabel: finding.clientName ? `${finding.clientName} (${finding.clientIp})` : finding.clientIp,
            message: finding.summary,
            confidence: finding.confidence,
            detector: "dns_heuristic",
            evidence: { ...finding.evidence, window_minutes: this.dnsWindowMs / 60_000 },
            dedupKey: `dns_anomaly:${finding.clientIp}:${finding.heuristic}`,
            at,
          })
        ) {
          raised++;
        }
      }
      report.dns = { ok: true, clients, findings: findings.length, raised, error: null };
    } catch (error) {
      report.dns = { ok: false, clients: 0, findings: 0, raised: 0, error: errorMessage(error) };
    }
  }

  // -----------------------------------------------------------------------
  // Suspicious services: recorded open ports × curated seed flags
  // -----------------------------------------------------------------------

  private runServices(report: SecurityLoopReport): void {
    try {
      const suspicious = this.deps.seeds.list().filter((seed) => seed.protocol === "tcp" && seed.suspicious);
      const at = nowIso();
      let checked = 0;
      let findings = 0;
      let raised = 0;
      for (const device of this.deps.devices.all()) {
        if (!device.openPorts || device.openPorts.length === 0) continue;
        checked++;
        for (const port of device.openPorts) {
          const seed = suspicious.find((candidate) => candidate.port === port);
          if (!seed) continue;
          findings++;
          const targetLabel = device.name ? `${device.name} (${device.ip})` : device.ip;
          if (
            this.tryRaise({
              kind: "suspicious_service",
              deviceId: device.id,
              targetLabel,
              // Deterministic inputs (the scan result, the curation list):
              // no confidence label — this is an exposure fact, and the
              // message says so plainly instead of implying a compromise.
              confidence: null,
              detector: "service_scan",
              message: `port ${seed.port} (${seed.name}) open on ${targetLabel} — curated suspicious service: ${seed.description}. An open port is an exposure finding, not evidence of compromise.`,
              evidence: {
                port: seed.port,
                protocol: "tcp",
                service: seed.name,
                description: seed.description,
                device_ip: device.ip,
              },
              dedupKey: `suspicious_service:${device.id}:${port}/tcp`,
              at,
            })
          ) {
            raised++;
          }
        }
      }
      report.services = { ok: true, checked, findings, raised, error: null };
    } catch (error) {
      report.services = { ok: false, checked: 0, findings: 0, raised: 0, error: errorMessage(error) };
    }
  }

  // -----------------------------------------------------------------------
  // The shared raising gate
  // -----------------------------------------------------------------------

  /**
   * Raises one alert behind the per-key cooldown. Returns true when a new
   * alert landed. A live alert with the same key (repo dedup) counts as
   * "nothing to do"; a key raised within the cooldown window is held back
   * even if its alert was dismissed — a dismissed suspicion re-arms at most
   * once per cooldown instead of on the next tick.
   */
  private tryRaise(input: AlertRaiseInput): boolean {
    const now = Date.now();
    const last = this.lastRaisedAt.get(input.dedupKey);
    if (last !== undefined && now - last < this.raiseCooldownMs) return false;
    const record = this.deps.alerts.raise(input);
    if (record === null) return false; // a live alert already carries this key
    this.lastRaisedAt.set(input.dedupKey, now);
    this.raisedTotal++;
    this.deps.onAlertRaised?.(record);
    return true;
  }
}