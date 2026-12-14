import { nowIso } from "../db/index";
import type { DeviceRepo, DnsProviderRepo, DnsSyncStateRepo, GroupRepo, PolicyRepo } from "../db/repos";
import type {
  DeviceGroup,
  DeviceRecord,
  DnsCheckResult,
  DnsClientInfo,
  DnsFilteringStatus,
  DnsPolicyPreviewEntry,
  DnsPolicySyncReport,
  DnsPolicyVerificationFailure,
  DnsSyncStateRecord,
} from "../shared/types";
import type { SafeDnsConfig } from "./dns-manager";
import { isBlockingReason } from "./dns-query-log";

/**
 * The policy engine's view of the configured DNS instance. {@link DnsManager}
 * satisfies this structurally; tests supply a fake so reconciliation is
 * testable without a live instance.
 */
export interface DnsPolicySource {
  readonly configured: boolean;
  safeConfig(): SafeDnsConfig | null;
  getFilteringStatus(): Promise<DnsFilteringStatus>;
  getClients(): Promise<DnsClientInfo[]>;
  setUserRules(rules: string[]): Promise<void>;
  addClient(name: string, ids: string[]): Promise<void>;
  updateClient(originalName: string, client: DnsClientInfo): Promise<void>;
  removeClient(name: string): Promise<void>;
  /** `client` must be the device IP — verified live: check_host resolves IPs, not client names. */
  checkHost(host: string, client?: string | null): Promise<DnsCheckResult>;
}

export interface DnsPolicyEngineDeps {
  policies: PolicyRepo;
  syncState: DnsSyncStateRepo;
  providers: DnsProviderRepo;
  devices: DeviceRepo;
  groups: GroupRepo;
}

export interface DnsPolicyEngineOptions {
  /** Timer period for {@link DnsPolicyEngine.start} (default 60 s). */
  reconcileIntervalMs?: number;
  /** check_host rounds a verification gets — set_rules applies asynchronously (verified live). */
  verifyRounds?: number;
  /** Delay between verification rounds in ms (default 1000). */
  verifyDelayMs?: number;
  /** Cap on verified sample domains per device per direction (default 3). */
  maxVerifyDomainsPerDevice?: number;
}

/** One device's effective enforcement set, as computed from the policy store. */
interface DevicePlan {
  device: DeviceRecord;
  baseName: string;
  /** Deterministic collision-avoiding alternative (device-id derived, stable). */
  fallbackName: string;
  blockDomains: string[];
  allowDomains: string[];
}

/** A plan plus the client name it will own on the instance. */
interface Placement {
  plan: DevicePlan;
  name: string;
  /** The instance's existing client under that name, if any. */
  existing: DnsClientInfo | null;
}

const CLIENT_PREFIX = "homelan-";

function slugify(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Ordered equality — the user-rule slot is an ordered admission list. */
function sameRules(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((rule, i) => rule === b[i]);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
/**
 * Reconciles Homelan's DNS policy store onto a DNS instance (AdGuard first).
 *
 * The engine is the only writer of the instance's user-rule slot: it
 * regenerates the full set — `$client`-scoped block/allow rules for every
 * assigned device — from SQLite on every sync. The ownership guard (below)
 * makes that safe: a slot that is not empty and not exactly the rules Homelan
 * last sent belongs to someone else and is never clobbered.
 */
export class DnsPolicyEngine {
  private timer: ReturnType<typeof setInterval> | null = null;
  /** Serialises concurrent reconcile() calls (timer tick vs. manual sync). */
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly source: DnsPolicySource,
    private readonly deps: DnsPolicyEngineDeps,
    private readonly options: DnsPolicyEngineOptions = {},
  ) {}

  // ------------------------------------------------------------------ timer

  /**
   * Starts the periodic reconcile. Gated: a tick does nothing unless a DNS
   * instance is configured AND write control is enabled — the manual sync
   * endpoint is deliberately NOT gated and answers with an honest skipped
   * report instead.
   */
  start(): void {
    if (this.timer) return;
    const intervalMs = this.options.reconcileIntervalMs ?? 60_000;
    this.timer = setInterval(() => {
      void this.tick();
    }, intervalMs);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private async tick(): Promise<void> {
    try {
      if (!this.source.configured) return;
      if (!this.source.safeConfig()?.enableWriteControl) return;
      await this.reconcile();
    } catch (e) {
      // The timer must never crash the process; the next tick retries.
      console.warn(`[dns-policy] reconcile failed: ${errMessage(e)}`);
    }
  }

  // ----------------------------------------------------------------- preview

  /** What enforcement WOULD look like, without touching the instance. */
  preview(): DnsPolicyPreviewEntry[] {
    const { plans } = this.computePlans();
    const { placements } = this.assignNames(plans, new Map());
    return placements.map(({ plan, name }) => ({
      deviceId: plan.device.id ?? plan.device.ip,
      ip: plan.device.ip,
      deviceName: plan.device.name ?? plan.device.hostname ?? null,
      clientName: name,
      blockDomains: plan.blockDomains,
      allowDomains: plan.allowDomains,
    }));
  }

  /** The sync-state row for the currently configured instance, if any. */
  syncStateSnapshot(): DnsSyncStateRecord | null {
    const config = this.source.safeConfig();
    if (!this.source.configured || config === null) return null;
    const provider = this.deps.providers.findByKindAndBaseUrl("adguard", config.baseUrl);
    if (provider === undefined) return null;
    return this.deps.syncState.get(provider.id) ?? null;
  }

  // ------------------------------------------------------------- planning

  /**
   * Computes each device's effective enforcement set from the policy store.
   *
   * Semantics (decided for commit Q):
   *   * a device's block set is the UNION of block domains across its active
   *     `dns_profile` assignments (device-targeted or via a group);
   *   * an allow domain on ANY active profile excludes it — allow wins across
   *     profiles (an instance-level `@@` exception also beats `$client`
   *     blocks, verified live, so this mirrors the instance);
   *   * assignments outside their validFrom/validUntil window are inactive;
   *   * assignment targets that no longer exist are reported, never guessed;
   *   * output is deterministic (devices by IP, domains sorted).
   */
  private computePlans(): { plans: DevicePlan[]; skippedTargets: string[] } {
    const policies = this.deps.policies.list().filter((policy) => policy.kind === "dns_profile");
    const groups = new Map<string, DeviceGroup>(this.deps.groups.listGroups().map((g) => [g.id, g]));
    const now = Date.now();
    const skippedTargets: string[] = [];

    interface Accumulator {
      device: DeviceRecord;
      blocks: Set<string>;
      allows: Set<string>;
    }
    // Keyed by IP: the devices table holds one row per address, and every
    // path here resolves devices through the repo by id or by ip.
    const byDevice = new Map<string, Accumulator>();
    const accumulate = (device: DeviceRecord, spec: { blockDomains: string[]; allowDomains: string[] }): void => {
      let acc = byDevice.get(device.ip);
      if (!acc) {
        acc = { device, blocks: new Set(), allows: new Set() };
        byDevice.set(device.ip, acc);
      }
      for (const domain of spec.blockDomains) acc.blocks.add(domain);
      for (const domain of spec.allowDomains) acc.allows.add(domain);
    };

    for (const policy of policies) {
      for (const assignment of policy.assignments) {
        if (assignment.validFrom !== null && Date.parse(assignment.validFrom) > now) continue;
        if (assignment.validUntil !== null && Date.parse(assignment.validUntil) < now) continue;
        if (assignment.targetType === "device") {
          const device = this.deps.devices.byId(assignment.targetId);
          if (!device) {
            skippedTargets.push(`device:${assignment.targetId}`);
            continue;
          }
          accumulate(device, policy.spec);
        } else {
          const group = groups.get(assignment.targetId);
          if (!group) {
            skippedTargets.push(`group:${assignment.targetId}`);
            continue;
          }
          for (const ip of group.memberIps) {
            const device = this.deps.devices.get(ip);
            if (!device) continue; // dangling membership (no device row) — nothing to register
            accumulate(device, policy.spec);
          }
        }
      }
    }

    const plans: DevicePlan[] = [...byDevice.values()].map(({ device, blocks, allows }) => {
      const label = slugify(device.name ?? device.hostname ?? "");
      // The UUID is the stable identity for the no-name fallback; the IP is
      // only a last resort (records always carry an id when read from the DB).
      const idPart = device.id ? device.id.replace(/-/g, "").slice(0, 8) : device.ip.replace(/\./g, "-");
      return {
        device,
        baseName: `${CLIENT_PREFIX}${label || idPart}`,
        // Stable per device: the same fallback every tick, so a collision
        // never churns the client list.
        fallbackName: `${CLIENT_PREFIX}${label || idPart}-${idPart}`,
        blockDomains: [...blocks].filter((domain) => !allows.has(domain)).sort(),
        allowDomains: [...allows].sort(),
      };
    });
    plans.sort((a, b) => a.device.ip.localeCompare(b.device.ip));
    return { plans, skippedTargets };
  }

  /**
   * Assigns each plan a client name against the instance's current client
   * list. Names are only ever claimed from the free pool or from existing
   * `homelan-`-prefixed clients; operator clients are never touched. A
   * duplicate base name falls back to the device-id-suffixed name.
   */
  private assignNames(
    plans: DevicePlan[],
    existingByName: Map<string, DnsClientInfo>,
  ): { placements: Placement[]; unplaced: DevicePlan[] } {
    const placements: Placement[] = [];
    const unplaced: DevicePlan[] = [];
    const claimed = new Set<string>();

    for (const plan of plans) {
      let chosen: string | null = null;
      let existing: DnsClientInfo | null = null;
      for (const candidate of [plan.baseName, plan.fallbackName]) {
        if (claimed.has(candidate)) continue; // claimed by an earlier plan this run
        const found = existingByName.get(candidate);
        if (!found) {
          chosen = candidate; // free name
          break;
        }
        if (!candidate.startsWith(CLIENT_PREFIX)) continue; // an operator client — never steal
        chosen = candidate; // an existing homelan client we may own (IP may have changed)
        existing = found;
        break;
      }
      if (chosen === null) {
        unplaced.push(plan); // pathological: both names taken — skip this device for this run
        continue;
      }
      claimed.add(chosen);
      placements.push({ plan, name: chosen, existing });
    }
    return { placements, unplaced };
  }

  /** The AdGuard rules enforcing one device's set, scoped to its client. */
  private rulesFor(plan: DevicePlan, clientName: string): string[] {
    const rules: string[] = [];
    for (const domain of plan.blockDomains) rules.push(`||${domain}^$client='${clientName}'`);
    for (const domain of plan.allowDomains) rules.push(`@@||${domain}^$client='${clientName}'`);
    return rules;
  }

  // -------------------------------------------------------------- reconcile

  /**
   * Runs one full reconciliation. Serialised against concurrent calls (timer
   * tick vs. manual sync) so two runs never interleave writes.
   */
  reconcile(): Promise<DnsPolicySyncReport> {
    const run = this.queue.then(() => this.doReconcile());
    this.queue = run.catch(() => undefined);
    return run;
  }

  private failedReport(revision: number, error: string): DnsPolicySyncReport {
    return { ok: false, outcome: "failed", changed: false, revision, rules: 0, clients: 0, devices: 0, skippedTargets: [], verification: null, error };
  }

  /**
   * Records a failed attempt. The policy revision and applied rules of the
   * last SUCCESSFUL sync are preserved, so the skip condition stays accurate
   * and the ownership guard keeps passing on the next tick.
   */
  private recordFailed(providerId: number, state: DnsSyncStateRecord | undefined, appliedRules: string[], error: string): void {
    this.deps.syncState.record({
      providerId,
      policyRevision: state?.policyRevision ?? 0,
      lastSyncAt: nowIso(),
      status: "failed",
      error,
      appliedRules,
    });
  }

  private async doReconcile(): Promise<DnsPolicySyncReport> {
    const revision = this.deps.policies.currentRevision();
    const config = this.source.safeConfig();
    if (!this.source.configured || config === null) {
      return { ok: false, outcome: "unconfigured", changed: false, revision, rules: 0, clients: 0, devices: 0, skippedTargets: [], verification: null, error: "no DNS provider is configured" };
    }

    const providerId = this.deps.providers.ensure("adguard", config.baseUrl);
    const state = this.deps.syncState.get(providerId);
    const previousRules = state?.appliedRules ?? [];

    // Write control is an explicit opt-in; without it the engine can do no
    // more than report the skip honestly.
    if (!config.enableWriteControl) {
      this.deps.syncState.record({ providerId, policyRevision: state?.policyRevision ?? 0, lastSyncAt: nowIso(), status: "skipped", error: null, appliedRules: previousRules });
      return { ok: false, outcome: "skipped", changed: false, revision, rules: 0, clients: 0, devices: 0, skippedTargets: [], verification: null, error: "write control is disabled in the DNS configuration" };
    }

    // ------------------------------------------------------ ownership guard
    let status: DnsFilteringStatus;
    try {
      status = await this.source.getFilteringStatus();
    } catch (e) {
      // Transport failure: the sync state describes the last real outcome
      // and is deliberately left untouched.
      return this.failedReport(revision, `could not read filtering status: ${errMessage(e)}`);
    }

    const ownsSlot = status.userRules.length === 0 || sameRules(status.userRules, previousRules);
    if (!ownsSlot) {
      const error = `the instance's user-rule slot holds ${status.userRules.length} foreign rule(s); Homelan refuses to overwrite them`;
      this.deps.syncState.record({ providerId, policyRevision: state?.policyRevision ?? 0, lastSyncAt: nowIso(), status: "failed", error, appliedRules: previousRules });
      return { ok: false, outcome: "refused", changed: false, revision, rules: 0, clients: 0, devices: 0, skippedTargets: [], verification: null, error };
    }

    let existingClients: DnsClientInfo[];
    try {
      existingClients = await this.source.getClients();
    } catch (e) {
      return this.failedReport(revision, `could not read clients: ${errMessage(e)}`);
    }

    // ---------------------------------------------------------------- plans
    const { plans, skippedTargets } = this.computePlans();
    const { placements, unplaced } = this.assignNames(plans, new Map(existingClients.map((c) => [c.name, c])));
    for (const plan of unplaced) {
      console.warn(`[dns-policy] no free client name for device ${plan.device.ip} (${plan.baseName}); skipped this run`);
    }

    const allRules: string[] = [];
    for (const placement of placements) allRules.push(...this.rulesFor(placement.plan, placement.name));
    const rulesChanged = !sameRules(status.userRules, allRules);

    // ------------------------------------------------------------ client set
    const toAdd: Array<{ name: string; ids: string[] }> = [];
    const toUpdate: Array<{ originalName: string; client: DnsClientInfo }> = [];
    const toRemove: string[] = [];
    const desiredNames = new Set(placements.map((p) => p.name));
    // AdGuard enforces unique client IPs. Reuse the old managed client on
    // a rename, preserving its settings and avoiding a duplicate-IP add.
    const staleByIp = new Map(existingClients
      .filter((c) => c.name.startsWith(CLIENT_PREFIX) && !desiredNames.has(c.name) && c.ids.length === 1)
      .map((c) => [c.ids[0], c]));
    for (const placement of placements) {
      const ids = [placement.plan.device.ip];
      if (placement.existing === null) {
        const previous = staleByIp.get(placement.plan.device.ip);
        if (previous) {
          toUpdate.push({ originalName: previous.name, client: { ...previous, name: placement.name } });
        } else {
          toAdd.push({ name: placement.name, ids });
        }
      } else if (!sameRules(placement.existing.ids, ids)) {
        toUpdate.push({ originalName: placement.name, client: { ...placement.existing, ids } });
      }
    }
    const updatedNames = new Set(toUpdate.map((u) => u.originalName));
    for (const client of existingClients) {
      // Stale cleanup removes ONLY clients Homelan created itself; operator
      // clients are never touched.
      if (client.name.startsWith(CLIENT_PREFIX) && !desiredNames.has(client.name) && !updatedNames.has(client.name)) toRemove.push(client.name);
    }
    const changed = rulesChanged || toAdd.length + toUpdate.length + toRemove.length > 0;

    // A prior write may have landed without actually taking effect. Never
    // promote a failed verification to synced on configuration equality.
    const alreadyInSync = state?.status === "synced" && state.policyRevision === revision;
    const filteringDisabled = placements.some(({ existing }) =>
      existing && !existing.useGlobalSettings && !existing.filteringEnabled);
    if (!changed && alreadyInSync && !filteringDisabled && status.enabled) {
      // The instance already matches the policy — including device state that
      // changed without a policy revision (a DHCP move, a rename). Record the
      // confirmation (lastSyncAt = last verified) and write nothing.
      this.deps.syncState.record({ providerId, policyRevision: revision, lastSyncAt: nowIso(), status: "synced", error: null, appliedRules: allRules });
      return {
        ok: true,
        outcome: "no_change",
        changed: false,
        revision,
        rules: allRules.length,
        clients: placements.length,
        devices: placements.length,
        skippedTargets,
        verification: null,
        error: null,
      };
    }

    // ---------------------------------------------------------------- writes
    if (rulesChanged) {
      try {
        await this.source.setUserRules(allRules);
      } catch (e) {
        const error = `set_rules failed: ${errMessage(e)}`;
        this.recordFailed(providerId, state, previousRules, error); // nothing landed
        return { ...this.failedReport(revision, error), skippedTargets };
      }
    }
    try {
      for (const addition of toAdd) await this.source.addClient(addition.name, addition.ids);
      for (const update of toUpdate) await this.source.updateClient(update.originalName, update.client);
      for (const name of toRemove) await this.source.removeClient(name);
    } catch (e) {
      // Rules (if written) ARE recorded as applied so the next tick's
      // ownership guard passes and the run self-heals.
      const error = `client sync failed: ${errMessage(e)}`;
      this.recordFailed(providerId, state, allRules, error);
      return { ...this.failedReport(revision, error), changed, skippedTargets };
    }

    // ----------------------------------------------------------- verification
    let verification: DnsPolicySyncReport["verification"] = null;
    if (placements.length > 0) {
      verification = await this.verify(placements);
      if (verification.failures.length > 0) {
        const first = verification.failures[0];
        const error = `verification failed for ${verification.failures.length} sample(s) (first: expected ${first.expected} for ${first.domain} via ${first.clientIp}, got ${first.actualReason})`;
        this.recordFailed(providerId, state, allRules, error);
        return { ok: false, outcome: "failed", changed, revision, rules: allRules.length, clients: placements.length, devices: placements.length, skippedTargets, verification, error };
      }
    }

    this.deps.syncState.record({ providerId, policyRevision: revision, lastSyncAt: nowIso(), status: "synced", error: null, appliedRules: allRules });
    return { ok: true, outcome: "synced", changed, revision, rules: allRules.length, clients: placements.length, devices: placements.length, skippedTargets, verification, error: null };
  }

  // ----------------------------------------------------------- verification

  /**
   * Proves enforcement per client with check_host — the only honest coverage
   * signal available (the instance has no per-client rule API). set_rules
   * applies asynchronously (verified live), so each direction is polled with
   * backoff instead of checked once. `client` is the device IP: check_host
   * resolves IPs, not client names (verified live).
   */
  private async verify(placements: Placement[]): Promise<{ checked: number; failures: DnsPolicyVerificationFailure[] }> {
    const sampleSize = this.options.maxVerifyDomainsPerDevice ?? 3;
    const rounds = this.options.verifyRounds ?? 5;
    const delayMs = this.options.verifyDelayMs ?? 1_000;

    const samples: Array<{ placement: Placement; domain: string; expected: "blocked" | "allowed" }> = [];
    for (const placement of placements) {
      for (const domain of placement.plan.blockDomains.slice(0, sampleSize)) samples.push({ placement, domain, expected: "blocked" });
      for (const domain of placement.plan.allowDomains.slice(0, sampleSize)) samples.push({ placement, domain, expected: "allowed" });
    }
    if (samples.length === 0) return { checked: 0, failures: [] };

    let failures: DnsPolicyVerificationFailure[] = [];
    for (let round = 0; round < rounds; round++) {
      if (round > 0) await sleep(delayMs);
      failures = [];
      for (const { placement, domain, expected } of samples) {
        const ip = placement.plan.device.ip;
        let reason: string;
        try {
          const result: DnsCheckResult = await this.source.checkHost(domain, ip);
          reason = result.reason;
        } catch (e) {
          reason = `check_host error: ${errMessage(e)}`;
        }
        const blocked = isBlockingReason(reason);
        if (expected === "blocked" ? !blocked : reason !== "NotFilteredWhiteList") {
          failures.push({ clientName: placement.name, clientIp: ip, domain, expected, actualReason: reason });
        }
      }
      if (failures.length === 0) return { checked: samples.length, failures: [] };
    }
    return { checked: samples.length, failures };
  }
}
