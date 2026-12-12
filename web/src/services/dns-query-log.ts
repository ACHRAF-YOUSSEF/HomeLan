import { nowIso } from "../db/index";
import type { DeviceRepo, DnsProviderRepo, DnsQueryInsert, DnsQueryRepo } from "../db/repos";
import type { DnsQueryLogOptions } from "../dns-integrations/types";
import type { DnsQueryEntry, DnsStatus } from "../shared/types";
import type { SafeDnsConfig } from "./dns-manager";

/**
 * What the ingestion loop needs from a DNS manager. {@link DnsManager}
 * satisfies this structurally; tests supply a fake so the loop logic is
 * testable without a live instance.
 */
export interface DnsQueryLogSource {
  readonly configured: boolean;
  safeConfig(): SafeDnsConfig | null;
  status(): DnsStatus;
  getQueryLog(options: DnsQueryLogOptions): Promise<DnsQueryEntry[]>;
}

export interface DnsQueryLogIngestDeps {
  queries: DnsQueryRepo;
  providers: DnsProviderRepo;
  /** Resolves client IPs to device UUIDs at ingest time (snapshot link). */
  devices: DeviceRepo;
}

export interface DnsQueryLogIngestOptions {
  /** Test hook: shorter poll interval so tests do not wait a full minute. */
  pollIntervalMs?: number;
  /** Retention window in days for the local mirror (default 30). */
  retentionDays?: number;
  /** Entries per provider page (default 500 — the documented paging size). */
  pageSize?: number;
}

export interface DnsQueryLogIngestReport {
  ok: boolean;
  /** Entries read from the provider this tick. */
  fetched: number;
  /** Rows actually stored (re-fetched entries are ignored by the unique key). */
  inserted: number;
  /** Mirror rows pruned by retention this tick. */
  pruned: number;
  error: string | null;
}

export interface DnsQueryLogIngestStatus {
  running: boolean;
  lastRunAt: string | null;
  lastError: string | null;
  /** Newest provider timestamp ingested so far (null before the first run). */
  highWater: string | null;
  /**
   * Oldest provider timestamp ingested while a backlog remains, or null when
   * the log tail has been reached (fully backfilled) — null also before the
   * first run, which is indistinguishable from "nothing to backfill" and is
   * surfaced as such.
   */
  backfillFrom: string | null;
  insertedTotal: number;
  lastReport: DnsQueryLogIngestReport | null;
}

/** How often the loop pulls the query log. 60 s keeps the mirror fresh
 *  without meaningfully loading a LAN DNS instance. */
const DEFAULT_POLL_INTERVAL_MS = 60_000;
const DEFAULT_RETENTION_DAYS = 30;
const PAGE_SIZE = 500;
/** Bounded catch-up: at most this many pages per tick (2000 entries). A
 *  backlog larger than this is caught up over subsequent ticks — the mirror
 *  is best-effort analytics, never a billing record. */
const MAX_PAGES_PER_TICK = 4;

/**
 * Which provider reasons mean "the DNS instance blocked this query". The
 * instance's own vocabulary is stored verbatim alongside; this derivation
 * only powers the blocked/unblocked split. `Filtered*` covers every current
 * and future blocklist/service/safety/parental/rate-limit reason; `Denied`
 * is the access-list denial. Anything else (Rewrite, Upstream*, Unfiltered,
 * NotFilteredNotFound, ...) is not a block — unknown reasons stay unblocked
 * rather than being guessed at.
 */
export function isBlockingReason(reason: string): boolean {
  return reason.startsWith("Filtered") || reason === "Denied";
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Pulls the DNS instance's query log into the local mirror on a timer
 * (commit P). The mirror is explicitly **ingestion, not the policy store**:
 * nothing here derives policy, and the instance's own log remains the
 * complete record.
 *
 * Per tick:
 *  1. catch up on new entries: fetch the newest page (paging deeper only
 *     while un-ingested entries can remain below it, bounded by
 *     MAX_PAGES_PER_TICK);
 *  2. continue any pending backfill: when the first tick could not reach the
 *     log tail (a busy instance's log can hold far more than one tick's page
 *     budget), drain it downward at one page per tick until the tail —
 *     `backfillFrom` — is reached;
 *  3. bulk-insert with INSERT OR IGNORE — pages re-fetched across ticks or
 *     after a restart never duplicate, so no cursor needs persisting;
 *  4. upsert the provider registry row with a last-known-status snapshot;
 *  5. prune mirror rows older than the retention window.
 *
 * The loop is self-healing: an unconfigured instance is a no-op (it may be
 * configured later at runtime), an unreachable one records an honest error
 * and retries — the loop never dies on a provider failure, and nothing is
 * ever simulated.
 */
export class DnsQueryLogIngest {
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private stopped = false;
  private highWater: string | null = null;
  /** Oldest ingested timestamp while a backlog remains; null = tail reached. */
  private backfillFrom: string | null = null;
  private insertedTotal = 0;
  private lastRunAt: string | null = null;
  private lastError: string | null = null;
  private lastReport: DnsQueryLogIngestReport | null = null;

  private readonly pollIntervalMs: number;
  private readonly retentionDays: number;
  private readonly pageSize: number;

  constructor(
    private readonly source: DnsQueryLogSource,
    private readonly deps: DnsQueryLogIngestDeps,
    options: DnsQueryLogIngestOptions = {},
  ) {
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.retentionDays = options.retentionDays ?? DEFAULT_RETENTION_DAYS;
    this.pageSize = options.pageSize ?? PAGE_SIZE;
  }

  status(): DnsQueryLogIngestStatus {
    return {
      running: !this.stopped,
      lastRunAt: this.lastRunAt,
      lastError: this.lastError,
      highWater: this.highWater,
      backfillFrom: this.backfillFrom,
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
  async runOnce(): Promise<DnsQueryLogIngestReport> {
    if (!this.source.configured) {
      const report: DnsQueryLogIngestReport = { ok: true, fetched: 0, inserted: 0, pruned: 0, error: null };
      this.lastReport = report;
      return report;
    }
    try {
      const { fetched, inserted } = await this.ingestPages();
      this.insertedTotal += inserted;

      // Registry row: the instance was reached, so record it with a
      // last-known-status snapshot (a cache for offline display).
      const config = this.source.safeConfig();
      if (config) {
        this.deps.providers.upsert(config.provider, config.baseUrl, JSON.stringify(this.source.status()), nowIso());
      }

      const pruned = this.deps.queries.pruneBefore(this.retentionCutoff());
      this.lastError = null;
      this.lastRunAt = nowIso();
      const report: DnsQueryLogIngestReport = { ok: true, fetched, inserted, pruned, error: null };
      this.lastReport = report;
      return report;
    } catch (error) {
      // Honest failure state: the previous mirror stays untouched, the error
      // explains why nothing updated, and the next tick retries.
      this.lastError = errorMessage(error);
      this.lastRunAt = nowIso();
      const report: DnsQueryLogIngestReport = { ok: false, fetched: 0, inserted: 0, pruned: 0, error: this.lastError };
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

  /**
   * Phase 1 — catch up on new entries, newest-first. The high-water mark is
   * compared **before** this tick's updates: a page is only followed by a
   * deeper one while its oldest entry is still newer than the known
   * watermark, i.e. while un-ingested entries can remain below it.
   *
   * Phase 2 — pending backfill. When phase 1 ended at the page cap without
   * ever seeing the log tail (the first tick of a busy instance), remember
   * the oldest ingested timestamp as `backfillFrom` and drain one page
   * downward per subsequent tick until the tail is reached. The high-water
   * mark only moves forward, so without phase 2 everything below the first
   * tick's pages would be skipped forever.
   */
  private async ingestPages(): Promise<{ fetched: number; inserted: number }> {
    const knownWater = this.highWater;
    const firstRun = knownWater === null;
    // Resolved once per tick: every row of this tick shares the same provider.
    const providerKind = this.source.safeConfig()?.provider ?? "unknown";
    let fetched = 0;
    let inserted = 0;
    let olderThan: string | null = null;
    let tailReached = false;

    for (let page = 0; page < MAX_PAGES_PER_TICK; page++) {
      const entries = await this.source.getQueryLog({ limit: this.pageSize, olderThan });
      if (entries.length === 0) {
        tailReached = true;
        break;
      }
      fetched += entries.length;
      inserted += this.deps.queries.insertMany(entries.map((entry) => this.toRow(entry, providerKind)));

      // Newest-first ordering: entries[0] is the newest on this page.
      if (this.highWater === null || entries[0].time > this.highWater) this.highWater = entries[0].time;

      const oldest = entries[entries.length - 1].time;
      // On the first run only, track how far down phase 1 got: if it ends at
      // the page cap, phase 2 drains the remainder from this cursor. On
      // later ticks phase 1 re-reads already-ingested pages and must never
      // move the cursor — only phase 2 moves it, downward.
      if (firstRun) this.backfillFrom = oldest;
      if (entries.length < this.pageSize) {
        tailReached = true; // the provider's log tail — fully backfilled
        break;
      }
      if (knownWater !== null && oldest <= knownWater) break; // only ingested territory remains
      olderThan = oldest;
    }

    if (tailReached) {
      this.backfillFrom = null; // log tail reached (or log emptied): nothing pending
    }

    // Phase 2: continue a pending backfill one page per tick.
    if (!tailReached && this.backfillFrom !== null) {
      const entries = await this.source.getQueryLog({ limit: this.pageSize, olderThan: this.backfillFrom });
      fetched += entries.length;
      if (entries.length > 0) {
        inserted += this.deps.queries.insertMany(entries.map((entry) => this.toRow(entry, providerKind)));
        this.backfillFrom = entries[entries.length - 1].time;
      }
      if (entries.length < this.pageSize) this.backfillFrom = null; // tail reached
    }

    return { fetched, inserted };
  }

  /** Maps a provider entry to a mirror row, resolving the device link now
   *  (a snapshot — a later DHCP move does not rewrite history). */
  private toRow(entry: DnsQueryEntry, providerKind: string): DnsQueryInsert {
    return {
      provider: providerKind,
      clientIp: entry.client,
      clientName: entry.clientName,
      clientDeviceId: this.deps.devices.idForIp(entry.client) ?? null,
      domain: entry.question.name,
      qtype: entry.question.type,
      qclass: entry.question.class,
      responseStatus: entry.status,
      reason: entry.reason,
      blocked: isBlockingReason(entry.reason),
      answers: entry.answers,
      cached: entry.cached,
      elapsedMs: entry.elapsedMs,
      upstream: entry.upstream,
      rules: entry.rules,
      answerDnssec: entry.answerDnssec,
      proto: entry.proto,
      at: entry.time,
    };
  }

  private retentionCutoff(): string {
    return new Date(Date.now() - this.retentionDays * 86_400_000).toISOString();
  }
}