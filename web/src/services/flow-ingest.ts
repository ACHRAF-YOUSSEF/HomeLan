import { nowIso } from "../db/index";
import type { CaptureSourceRepo, DeviceRepo, TrafficFlowInsert, TrafficFlowRepo } from "../db/repos";
import type { EngineCaptureStatus, EngineFlow } from "./engine-client";

/**
 * What the ingestion loop needs from the engine. {@link EngineClient}
 * satisfies this structurally; tests supply a fake so the loop logic is
 * testable without a live engine or CAP_NET_RAW.
 */
export interface FlowIngestSource {
  readonly configured: boolean;
  captureStatus(): Promise<EngineCaptureStatus>;
  flows(limit: number): Promise<{ flows: EngineFlow[] }>;
}

export interface FlowIngestDeps {
  flows: TrafficFlowRepo;
  sources: CaptureSourceRepo;
  /** Resolves flow IPs to device UUIDs at ingest time (snapshot link). */
  devices: DeviceRepo;
}

export interface FlowIngestOptions {
  /** Test hook: shorter poll interval so tests do not wait a full minute. */
  pollIntervalMs?: number;
  /** Retention window in days for the local mirror (default 30). */
  retentionDays?: number;
  /** Flows pulled per tick (the engine caps its limit at 5000). */
  pageSize?: number;
}

export interface FlowIngestReport {
  ok: boolean;
  /** Whether the engine capture was running on this tick. */
  captureRunning: boolean;
  /** Flows read from the engine this tick. */
  fetched: number;
  /** Mirror rows inserted or updated this tick. */
  upserted: number;
  /** Mirror rows pruned by retention this tick. */
  pruned: number;
  error: string | null;
}

export interface FlowIngestStatus {
  running: boolean;
  lastRunAt: string | null;
  lastError: string | null;
  /** Whether the engine capture was running on the newest observed tick. */
  captureRunning: boolean | null;
  insertedTotal: number;
  lastReport: FlowIngestReport | null;
}

/**
 * How often the loop polls the engine. 30 s: the engine's flow table is an
 * in-memory aggregate behind a loopback HTTP API, so a poll is cheap, and
 * flow granularity finer than this adds nothing the UI shows.
 */
const DEFAULT_POLL_INTERVAL_MS = 30_000;
const DEFAULT_RETENTION_DAYS = 30;
const DEFAULT_PAGE_SIZE = 5000;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Pulls the engine's aggregated capture flows into the local mirror on a
 * timer (commit U). The mirror is explicitly **ingestion, not the engine's
 * state**: the engine keeps its aggregates in memory only and never
 * persists, so this table is what survives a restart — with the engine's
 * honesty intact:
 *
 *  * every tick first reads the capture status; the registry row records
 *    running/interface/last-error verbatim, so the dashboard can state the
 *    capture's actual state (including "not running") without guessing;
 *  * flows are fetched only while a capture is running — an idle engine
 *    serves an empty table, and storing that empty read as "the traffic"
 *    would be a lie by omission;
 *  * upserts REPLACE the engine's current session aggregates (a capture
 *    restart legitimately resets counters); device links are ingest-time
 *    snapshots, never rewritten afterwards;
 *  * the §18 visibility limits travel with the engine's flows response and
 *    are surfaced by the read side — nothing here implies unicast between
 *    other devices is observed;
 *  * retention prunes by `last_at` age.
 *
 * The loop is self-healing: an unconfigured engine is a no-op, an
 * unreachable one records an honest error on the registry row and retries —
 * the loop never dies on an engine failure, and nothing is ever simulated.
 */
export class FlowIngest {
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private stopped = false;
  private insertedTotal = 0;
  private captureRunning: boolean | null = null;
  private lastRunAt: string | null = null;
  private lastError: string | null = null;
  private lastReport: FlowIngestReport | null = null;

  private readonly pollIntervalMs: number;
  private readonly retentionDays: number;
  private readonly pageSize: number;

  constructor(
    private readonly source: FlowIngestSource,
    private readonly deps: FlowIngestDeps,
    options: FlowIngestOptions = {},
  ) {
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.retentionDays = options.retentionDays ?? DEFAULT_RETENTION_DAYS;
    this.pageSize = options.pageSize ?? DEFAULT_PAGE_SIZE;
  }

  status(): FlowIngestStatus {
    return {
      running: !this.stopped,
      lastRunAt: this.lastRunAt,
      lastError: this.lastError,
      captureRunning: this.captureRunning,
      insertedTotal: this.insertedTotal,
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

  /** One ingestion tick, directly callable (tests drive this; the loop just
   *  chains it). Never throws: failures surface in the report. */
  async runOnce(): Promise<FlowIngestReport> {
    if (!this.source.configured) {
      const report: FlowIngestReport = { ok: true, captureRunning: false, fetched: 0, upserted: 0, pruned: 0, error: null };
      this.lastReport = report;
      return report;
    }
    try {
      const status = await this.source.captureStatus();
      this.captureRunning = status.running;

      // Registry row: the engine was reached, so record its actual state —
      // running flag, interface, and a last-known snapshot (a cache for
      // offline display). A successful poll clears the recorded error.
      this.deps.sources.upsertEngine(JSON.stringify(status), status.interface, status.running, nowIso());

      let fetched = 0;
      let upserted = 0;
      if (status.running) {
        const { flows } = await this.source.flows(this.pageSize);
        fetched = flows.length;
        upserted = this.deps.flows.upsertMany(flows.map((flow) => this.toRow(flow)));
        this.insertedTotal += upserted;
      }

      const pruned = this.deps.flows.pruneBefore(this.retentionCutoff());
      this.lastError = null;
      this.lastRunAt = nowIso();
      const report: FlowIngestReport = { ok: true, captureRunning: status.running, fetched, upserted, pruned, error: null };
      this.lastReport = report;
      return report;
    } catch (error) {
      // Honest failure state: the previous mirror stays untouched, the error
      // is recorded on the registry row (the last-known active flag stays —
      // an unreachable engine does not mean capture stopped), and the next
      // tick retries.
      const message = errorMessage(error);
      this.lastError = message;
      this.lastRunAt = nowIso();
      try {
        this.deps.sources.recordEngineError(message);
      } catch {
        // Registry write failed too (db trouble): the report still carries
        // the error; nothing else can be said honestly.
      }
      const report: FlowIngestReport = { ok: false, captureRunning: false, fetched: 0, upserted: 0, pruned: 0, error: message };
      this.lastReport = report;
      return report;
    }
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

  /** Maps an engine flow to a mirror row, resolving device links now
   *  (a snapshot — a later DHCP move does not rewrite history). */
  private toRow(flow: EngineFlow): TrafficFlowInsert {
    return {
      srcIp: flow.src_ip,
      dstIp: flow.dst_ip,
      srcDeviceId: this.deps.devices.idForIp(flow.src_ip) ?? null,
      dstDeviceId: this.deps.devices.idForIp(flow.dst_ip) ?? null,
      srcPort: flow.src_port,
      dstPort: flow.dst_port,
      proto: flow.proto,
      service: flow.service,
      bytes: flow.bytes,
      packets: flow.packets,
      firstAt: flow.first_at,
      lastAt: flow.last_at,
      captureSource: flow.capture_source,
      direction: flow.direction,
    };
  }

  private retentionCutoff(): string {
    return new Date(Date.now() - this.retentionDays * 86_400_000).toISOString();
  }
}