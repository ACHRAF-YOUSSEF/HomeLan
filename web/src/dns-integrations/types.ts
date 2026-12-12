import type {
  DnsAccessList,
  DnsCapabilities,
  DnsCheckResult,
  DnsClientInfo,
  DnsFilteringStatus,
  DnsQueryEntry,
  DnsRewriteList,
  DnsServerStatus,
} from "../shared/types";

/** Machine-readable failure reasons every provider must map onto. */
export type DnsErrorCode =
  | "unauthorized"
  | "unreachable"
  | "unsupported_operation"
  | "bad_response";

/**
 * Every DNS integration failure is a {@link DnsError} with one of the codes
 * above, so routes can translate them into honest API responses (401/502/501)
 * instead of guessing. `httpStatus` carries the upstream HTTP status when the
 * failure came from an HTTP response — capability detection relies on it to
 * tell "subsystem not served" (404/405) apart from "subsystem broken".
 */
export class DnsError extends Error {
  constructor(
    public readonly code: DnsErrorCode,
    message: string,
    public readonly httpStatus?: number,
  ) {
    super(message);
    this.name = "DnsError";
  }
}

/** Connection parameters every provider needs to reach its instance. */
export interface DnsProviderOptions {
  baseUrl: string;
  username: string;
  password?: string;
}

/** Options for one query-log read. */
export interface DnsQueryLogOptions {
  limit?: number;
  /** RFC3339 cursor: only entries strictly older than this are returned. */
  olderThan?: string | null;
  /** Substring filter on domain/client, as supported by the instance. */
  search?: string | null;
  /** Specific reasons to include (OR'd). Empty/undefined means no filter. */
  reasons?: string[];
}

/**
 * The standardised DNS management interface. Implementations may only claim
 * capabilities they have *detected* on the connected instance — every
 * operation must throw {@link DnsError} with code "unsupported_operation"
 * when the instance does not provide it. Write operations additionally
 * require the operator's explicit write-control opt-in. Nothing is ever
 * simulated.
 */
export interface DnsProvider {
  readonly id: string;
  readonly label: string;

  /** Authenticates and establishes/refreshes a session. */
  login(): Promise<void>;

  /** Best-effort session teardown; failures are non-fatal. */
  logout(): Promise<void>;

  /** Detects which subsystems this instance actually serves. */
  capabilities(): Promise<DnsCapabilities>;

  /** Instance status (version, protection state) — the connect-time probe. */
  serverStatus(): Promise<DnsServerStatus>;

  // -- reads ---------------------------------------------------------------

  getQueryLog(options: DnsQueryLogOptions): Promise<DnsQueryEntry[]>;

  getClients(): Promise<DnsClientInfo[]>;

  getFilteringStatus(): Promise<DnsFilteringStatus>;

  getRewrites(): Promise<DnsRewriteList>;

  getAccessList(): Promise<DnsAccessList>;

  /**
   * What the instance would do for `host` from `client` right now — the
   * verification tool every policy write is checked with (audit §19:
   * "verified per client").
   */
  checkHost(host: string, client?: string | null): Promise<DnsCheckResult>;

  // -- writes (gated by the provider's write-control opt-in) ---------------

  addFilterList(url: string, name: string | null, whitelist: boolean): Promise<void>;

  setFilterList(url: string, data: { name: string | null; enabled: boolean }, whitelist: boolean): Promise<void>;

  removeFilterList(url: string, whitelist: boolean): Promise<void>;

  /** Pulls upstream list updates now; returns how many lists were updated. */
  refreshFilterLists(): Promise<number>;

  /** Replaces ALL client-independent user rules (admission-list style). */
  setUserRules(rules: string[]): Promise<void>;

  addClient(name: string, ids: string[]): Promise<void>;

  updateClient(originalName: string, client: DnsClientInfo): Promise<void>;

  removeClient(name: string): Promise<void>;

  addRewrite(domain: string, answer: string, enabled: boolean): Promise<void>;

  deleteRewrite(domain: string, answer: string): Promise<void>;

  setAccessList(list: DnsAccessList): Promise<void>;
}