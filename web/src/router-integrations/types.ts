import type { RouterCapabilities, RouterClientInfo, RouterDiagnosticsReport, TrafficSample } from "../shared/types";

/** Machine-readable failure reasons every provider must map onto. */
export type RouterErrorCode =
  | "unauthorized"
  | "unreachable"
  | "unsupported_operation"
  | "bad_response";

/**
 * Every router integration failure is a {@link RouterError} with one of the
 * codes above, so routes can translate them into honest API responses
 * (401/502/501) instead of guessing.
 */
export class RouterError extends Error {
  constructor(
    public readonly code: RouterErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "RouterError";
  }
}

/** A control target as accepted by provider methods (at minimum an IP). */
export type ControlTarget = { ip?: string | null; mac?: string | null; name?: string | null };

/**
 * The standardised router/AP management interface. Implementations may only
 * claim capabilities they have *detected* on the connected device — every
 * operation must throw {@link RouterError} with code "unsupported_operation"
 * when the hardware/firmware does not provide it. Nothing is ever simulated.
 */
export interface RouterProvider {
  readonly id: string;
  readonly label: string;

  /** Detects which operations this specific device actually supports. */
  capabilities(): Promise<RouterCapabilities>;

  /** Authenticates and establishes/refreshes a session. */
  login(): Promise<void>;

  /** Best-effort session teardown; failures are non-fatal. */
  logout(): Promise<void>;

  getClients(): Promise<RouterClientInfo[]>;

  /** Throws "unsupported_operation" when the router has no traffic source. */
  getTraffic(client?: ControlTarget | null): Promise<TrafficSample | null>;

  /** Internet-access blocking (NOT a wireless disconnect — see UI wording). */
  blockInternet(target: ControlTarget): Promise<void>;

  unblockInternet(target: ControlTarget): Promise<void>;

  /**
   * Optional ordered verification report (gateway reachability, fingerprint,
   * handshake prerequisites, authenticated reads) for providers whose exact
   * behaviour must be confirmed on real hardware before writes are enabled.
   * Providers that do not implement it return nothing — the UI hides the tool.
   */
  diagnostics?(options?: { password?: string }): Promise<RouterDiagnosticsReport>;
}