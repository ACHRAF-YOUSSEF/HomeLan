/**
 * Machine-readable failure reasons every ZKTeco provider must map onto.
 * Kept to the same vocabulary as the router/DNS providers so the HTTP
 * layer translates them identically (auth gap, unsupported, unreachable).
 */
export type ZKTecoErrorCode = "unauthorized" | "unreachable" | "unsupported_operation" | "bad_response";

/**
 * Every ZKTeco integration failure is a {@link ZKTecoError} with one of the
 * codes above, so routes translate them into honest API responses (401/502/501)
 * instead of guessing. Nothing is ever simulated.
 */
export class ZKTecoError extends Error {
  constructor(
    public readonly code: ZKTecoErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ZKTecoError";
  }
}

/** Connection parameters every provider needs to reach its terminal. */
export interface ZKTecoProviderOptions {
  /** Terminal address on the LAN (IP or DNS-safe hostname). */
  host: string;
  /** Terminal comm port (4370 is the ZKTeco default — a default, not a fact). */
  port: number;
  /** The model string the operator registered; providers verify against it. */
  model: string;
}

/**
 * One punch record as a provider extracted it: a device-local record id and
 * its punch time, plus anything safely extracted beyond that. A provider may
 * NEVER return biometric templates, images, or the terminal's raw payload
 * here (audit §14.6) — this is a pointer, nothing more.
 */
export interface ZKTecoPunchRecord {
  /** Device-local record identifier (pointer only). */
  ref: string;
  /** Punch time as the terminal reported it, normalised to RFC3339. */
  at: string;
  /** Extra non-biometric metadata the provider safely extracted. */
  extra?: Record<string, unknown>;
}

/**
 * The standardised attendance-terminal interface (Phase 7). Implementations
 * are written only for protocols documented for a specific model family,
 * and every operation throws {@link ZKTecoError} with code
 * "unsupported_operation" when the connected terminal does not provide it.
 *
 * Privacy is part of the contract (audit §14.6): a provider may only ever
 * return punch *pointers* — device-local record ids and punch times — never
 * biometric templates, images, or raw terminal payloads.
 */
export interface ZKTecoProvider {
  readonly id: string;
  readonly label: string;

  /**
   * Connectivity + authentication probe against the terminal. Resolves with
   * what the device identified itself as (model/firmware), or throws
   * {@link ZKTecoError}. Never claims success it did not observe.
   */
  testConnection(): Promise<{ model: string; firmware?: string }>;

  /**
   * Pulls punch records newer than `since` (null = everything the terminal
   * still keeps). Returns {@link ZKTecoPunchRecord} pointers only.
   */
  pullRecords(since: Date | null): Promise<ZKTecoPunchRecord[]>;
}