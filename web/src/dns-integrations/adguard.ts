import type {
  DnsAccessList,
  DnsCapabilities,
  DnsCheckResult,
  DnsClientInfo,
  DnsFilterListInfo,
  DnsFilteringStatus,
  DnsQueryEntry,
  DnsRewriteList,
  DnsSafeSearch,
  DnsServerStatus,
} from "../shared/types";
import type { DnsProvider, DnsProviderOptions, DnsQueryLogOptions } from "./types";
import { DnsError } from "./types";

/**
 * AdGuard Home provider — the stable `/control/*` management API, verified
 * live against `adguard/adguardhome:v1.0.2` (see
 * docs/adguard-verification.md for every endpoint shape observed there).
 *
 * The V2 draft API (`/api/dns`, ...) is NOT served by stable releases; when
 * a future release promotes it, the transport here can be swapped without
 * touching the {@link DnsProvider} interface.
 *
 * Auth: `POST /control/login` sets an `agh_session` cookie; every request
 * replays it, and a 401 mid-session triggers exactly one re-login + retry
 * (the cookie can expire server-side). The session is never persisted —
 * only the credentials are, by the manager, at 0600.
 */

const REQUEST_TIMEOUT_MS = 10_000;

interface FetchOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  query?: Record<string, string | string[]>;
  /** Internal: false stops the 401 re-login retry from looping. */
  retry?: boolean;
}

export class AdGuardHomeProvider implements DnsProvider {
  readonly id = "adguard";
  readonly label = "AdGuard Home";

  private readonly baseUrl: string;
  private readonly username: string;
  private readonly password: string;
  private readonly enableWriteControl: boolean;
  private session: string | null = null;
  /** Coalesces concurrent re-logins so parallel probes cannot race. */
  private loginInFlight: Promise<void> | null = null;

  constructor(options: DnsProviderOptions & { enableWriteControl?: boolean }) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.username = options.username;
    this.password = options.password ?? "";
    this.enableWriteControl = options.enableWriteControl === true;
  }

  /** True once a session cookie has been captured (login succeeded). */
  get isAuthenticated(): boolean {
    return this.session !== null;
  }

  // ------------------------------------------------------------------ auth

  async login(): Promise<void> {
    if (!this.password) {
      throw new DnsError("unauthorized", "no password configured for the DNS instance");
    }
    let response: Response;
    try {
      response = await fetch(this.url("login"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: this.username, password: this.password }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (error) {
      throw new DnsError("unreachable", `cannot reach ${this.baseUrl}: ${describeError(error)}`);
    }
    if (response.status === 401) {
      throw new DnsError("unauthorized", "the DNS instance rejected the credentials", 401);
    }
    if (!response.ok) {
      throw new DnsError("bad_response", `login failed: HTTP ${response.status}`, response.status);
    }
    this.session = extractSessionCookie(response);
    if (!this.session) {
      throw new DnsError("bad_response", "login succeeded but no session cookie was set");
    }
  }

  async logout(): Promise<void> {
    if (!this.session) return;
    const session = this.session;
    this.session = null;
    try {
      // Logout is a GET answering 302 (the official UI uses a plain link);
      // best-effort teardown — failures must never be fatal.
      await fetch(this.url("logout"), {
        method: "GET",
        headers: { Cookie: `agh_session=${session}` },
        redirect: "manual",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      // Non-fatal by contract.
    }
  }

  // -------------------------------------------------------------- transport

  private url(path: string, query?: Record<string, string | string[]>): string {
    const url = new URL(`${this.baseUrl}/control/${path.replace(/^\/+/, "")}`);
    for (const [key, value] of Object.entries(query ?? {})) {
      for (const item of Array.isArray(value) ? value : [value]) {
        url.searchParams.append(key, item);
      }
    }
    return url.toString();
  }

  /** One authenticated request; 401 → a single re-login + replay. */
  private async request<T>(path: string, options: FetchOptions = {}): Promise<T> {
    const method = options.method ?? "GET";
    const send = async (): Promise<Response> => {
      const headers: Record<string, string> = {};
      if (options.body !== undefined) headers["Content-Type"] = "application/json";
      if (this.session) headers["Cookie"] = `agh_session=${this.session}`;
      try {
        return await fetch(this.url(path, options.query), {
          method,
          headers,
          ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
      } catch (error) {
        throw new DnsError("unreachable", `cannot reach ${this.baseUrl}: ${describeError(error)}`);
      }
    };

    let response = await send();
    if (response.status === 401 && options.retry !== false) {
      // The session cookie was rejected: re-authenticate once and replay.
      // Concurrent 401s coalesce onto a single login round-trip (relogin
      // shares the in-flight promise); a racer whose 401 lands after another
      // request already nulled `session` still waits here instead of failing.
      await this.relogin();
      response = await send();
    }
    if (response.status === 401) {
      throw new DnsError("unauthorized", "the DNS instance rejected the session", 401);
    }
    if (!response.ok) {
      throw new DnsError("bad_response", await responseMessage(response, `HTTP ${response.status}`), response.status);
    }
    return parseResponse<T>(response);
  }

  /** Coalesced re-login: parallel 401s share a single login round-trip. */
  private relogin(): Promise<void> {
    if (!this.loginInFlight) {
      this.loginInFlight = this.login().finally(() => {
        this.loginInFlight = null;
      });
    }
    return this.loginInFlight;
  }

  // ----------------------------------------------------------- capabilities

  async capabilities(): Promise<DnsCapabilities> {
    // Every capability is a real probe: 404/405 means the instance does not
    // serve that subsystem (honest "absent"); anything else that answers is
    // present. unauthorized/unreachable/5xx propagate — a broken subsystem
    // must never masquerade as a missing one.
    const probe = async (path: string, query?: Record<string, string>): Promise<boolean> => {
      try {
        await this.request(path, query ? { query } : undefined);
        return true;
      } catch (error) {
        if (
          error instanceof DnsError &&
          error.code === "bad_response" &&
          (error.httpStatus === 404 || error.httpStatus === 405)
        ) {
          return false;
        }
        throw error;
      }
    };

    const [queryLog, clients, filtering, rewrites, accessList, blockedServices, stats] = await Promise.all([
      probe("querylog", { limit: "1" }),
      probe("clients"),
      probe("filtering/status"),
      probe("rewrite/list"),
      probe("access/list"),
      probe("blocked_services/all"),
      probe("stats/config"),
    ]);
    return { queryLog, clients, filtering, rewrites, accessList, blockedServices, stats };
  }

  async serverStatus(): Promise<DnsServerStatus> {
    const raw = await this.request<Record<string, unknown>>("status");
    return {
      version: strOr(raw["version"], "unknown"),
      protectionEnabled: raw["protection_enabled"] === true,
      running: raw["running"] !== false,
      dnsPort: num(raw["dns_port"]),
      httpPort: num(raw["http_port"]),
      startTime: str(raw["start_time"], null),
      protectionDisabledDurationMs: num(raw["protection_disabled_duration"]),
    };
  }

  // ---------------------------------------------------------------- reads

  async getQueryLog(options: DnsQueryLogOptions): Promise<DnsQueryEntry[]> {
    const query: Record<string, string[]> = { limit: [String(clampLimit(options.limit))] };
    if (options.olderThan) query["older_than"] = [options.olderThan];
    if (options.search) query["search"] = [options.search];
    for (const reason of options.reasons ?? []) {
      (query["reason"] ??= []).push(reason);
    }
    // NOTE: the instance's own `status` filter param is deliberately not
    // used — the official UI never sends it (its status selector is a
    // client-side reason filter), and live testing showed no effect.
    const raw = await this.request<{ data?: unknown }>("querylog", { query });
    const entries = raw && typeof raw === "object" && Array.isArray((raw as { data?: unknown }).data)
      ? (raw as { data: unknown[] }).data
      : [];
    return entries.map(mapQueryEntry);
  }

  async getClients(): Promise<DnsClientInfo[]> {
    const raw = await this.request<{ clients?: unknown }>("clients");
    const clients = raw && typeof raw === "object" ? (raw as { clients?: unknown }).clients : null;
    if (!clients || typeof clients !== "object") return [];
    return Object.entries(clients as Record<string, unknown>).map(([name, value]) => mapClient(name, value));
  }

  async getFilteringStatus(): Promise<DnsFilteringStatus> {
    const raw = await this.request<Record<string, unknown>>("filtering/status");
    return {
      blocklists: mapFilterListArray(raw["filters"]),
      allowlists: mapFilterListArray(raw["whitelist_filters"]),
      userRules: strArray(raw["user_rules"]),
      // Verified unit: hours (the UI's "custom interval, in hours").
      interval: num(raw["interval"]) ?? 0,
      enabled: raw["enabled"] !== false,
    };
  }

  async getRewrites(): Promise<DnsRewriteList> {
    // Verified shape: a PLAIN array (no wrapping object).
    const raw = await this.request<unknown>("rewrite/list");
    const items = Array.isArray(raw) ? raw : [];
    return {
      rewrites: items.map((item) => {
        const entry = (item ?? {}) as Record<string, unknown>;
        return {
          domain: strRequired(entry["domain"]),
          answer: strRequired(entry["answer"]),
          enabled: entry["enabled"] !== false,
        };
      }),
      // The kill switch lives on its own endpoint; read it so the view is
      // honest about whether rewrites apply at all.
      enabled: await this.rewriteSettingsEnabled(),
    };
  }

  private async rewriteSettingsEnabled(): Promise<boolean> {
    try {
      const raw = await this.request<Record<string, unknown>>("rewrite/settings");
      return raw["enabled"] === true;
    } catch (error) {
      if (
        error instanceof DnsError &&
        error.code === "bad_response" &&
        (error.httpStatus === 404 || error.httpStatus === 405)
      ) {
        return false; // older instance without the settings endpoint
      }
      throw error;
    }
  }

  async getAccessList(): Promise<DnsAccessList> {
    const raw = await this.request<Record<string, unknown>>("access/list");
    return {
      allowedClients: strArray(raw["allowed_clients"]),
      disallowedClients: strArray(raw["disallowed_clients"]),
      blockedHosts: strArray(raw["blocked_hosts"]),
    };
  }

  async checkHost(host: string, client?: string | null): Promise<DnsCheckResult> {
    const query: Record<string, string> = { name: host };
    if (client) query["client"] = client;
    const raw = await this.request<Record<string, unknown>>("filtering/check_host", { query });
    return {
      reason: strRequired(raw["reason"]),
      rules: mapRules(raw["rules"]),
      serviceName: str(raw["service_name"], null),
      cname: str(raw["cname"], null),
      ipAddrs: Array.isArray(raw["ip_addrs"]) ? strArray(raw["ip_addrs"]) : null,
    };
  }

  // --------------------------------------------------------------- writes

  /**
   * Every write funnels through this gate. The opt-in lives on the stored
   * configuration (operator's explicit choice), mirroring the router
   * integration's firewall-control flag: misused writes can lock legitimate
   * clients out of the network.
   */
  private requireWriteControl(operation: string): void {
    if (!this.enableWriteControl) {
      throw new DnsError(
        "unsupported_operation",
        `write control is not enabled — '${operation}' requires the operator to enable write control for this DNS integration`,
      );
    }
  }

  async addFilterList(url: string, name: string | null, whitelist: boolean): Promise<void> {
    this.requireWriteControl("add a filter list");
    await this.request("filtering/add_url", {
      method: "POST",
      body: { url, ...(name ? { name } : {}), whitelist },
    });
  }

  async setFilterList(url: string, data: { name: string | null; enabled: boolean }, whitelist: boolean): Promise<void> {
    this.requireWriteControl("edit a filter list");
    await this.request("filtering/set_url", {
      method: "POST",
      // set_url expects the full record inside `data`; name defaults to the url.
      body: { url, whitelist, data: { url, name: data.name ?? url, enabled: data.enabled } },
    });
  }

  async removeFilterList(url: string, whitelist: boolean): Promise<void> {
    this.requireWriteControl("remove a filter list");
    await this.request("filtering/remove_url", { method: "POST", body: { url, whitelist } });
  }

  async refreshFilterLists(): Promise<number> {
    this.requireWriteControl("refresh filter lists");
    const raw = await this.request<{ updated?: unknown }>("filtering/refresh", { method: "POST", body: {} });
    return typeof raw?.updated === "number" ? raw.updated : 0;
  }

  async setUserRules(rules: string[]): Promise<void> {
    this.requireWriteControl("rewrite user rules");
    // Admission-list style: this REPLACES every client-independent rule.
    // Homelan regenerates the full set from its own database on each sync.
    await this.request("filtering/set_rules", { method: "POST", body: { rules } });
  }

  async addClient(name: string, ids: string[]): Promise<void> {
    this.requireWriteControl("add a client");
    // AdGuard otherwise defaults these booleans to false, silently bypassing
    // filtering for the very client targeted by the policy.
    await this.request("clients/add", {
      method: "POST",
      body: { name, ids, use_global_settings: true, filtering_enabled: true, use_global_blocked_services: true },
    });
  }

  async updateClient(originalName: string, client: DnsClientInfo): Promise<void> {
    this.requireWriteControl("update a client");
    await this.request("clients/update", {
      method: "POST",
      // The wrapped shape is required: a flat body fails with "empty name".
      body: { name: originalName, data: clientToPayload(client) },
    });
  }

  async removeClient(name: string): Promise<void> {
    this.requireWriteControl("remove a client");
    await this.request("clients/delete", { method: "POST", body: { name } });
  }

  async addRewrite(domain: string, answer: string, enabled: boolean): Promise<void> {
    this.requireWriteControl("add a rewrite");
    await this.request("rewrite/add", { method: "POST", body: { domain, answer, enabled } });
  }

  async deleteRewrite(domain: string, answer: string): Promise<void> {
    this.requireWriteControl("remove a rewrite");
    await this.request("rewrite/delete", { method: "POST", body: { domain, answer } });
  }

  async setAccessList(list: DnsAccessList): Promise<void> {
    this.requireWriteControl("rewrite the access list");
    await this.request("access/set", {
      method: "POST",
      body: {
        allowed_clients: list.allowedClients,
        disallowed_clients: list.disallowedClients,
        blocked_hosts: list.blockedHosts,
      },
    });
  }
}

// ---------------------------------------------------------------------------
// Response parsing / mapping helpers (defensive: the instance may omit fields)
// ---------------------------------------------------------------------------

function str(value: unknown, fallback: string | null): string | null {
  return typeof value === "string" && value !== "" ? value : fallback;
}

/** Like {@link str}, but for fields the wire contract says are always strings. */
function strRequired(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** Like {@link str}, but guaranteed non-null (the fallback is always kept). */
function strOr(value: unknown, fallback: string): string {
  return str(value, fallback) ?? fallback;
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function bool(value: unknown): boolean {
  return value === true;
}

function strArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function clampLimit(limit: number | undefined): number {
  const value = limit ?? 100;
  if (!Number.isFinite(value)) return 100;
  return Math.min(Math.max(Math.trunc(value), 1), 5000);
}

/** Pulls the agh_session value out of the login response's cookies. */
function extractSessionCookie(response: Response): string | null {
  const getter = (response.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  const cookies = typeof getter === "function" ? getter.call(response.headers) : [];
  const header = cookies.length > 0 ? cookies.join("; ") : response.headers.get("set-cookie") ?? "";
  const match = /agh_session=([^;\s]+)/.exec(header);
  return match ? match[1]! : null;
}

/**
 * Parses a control-API response: JSON when it is JSON, trimmed text
 * otherwise ("OK", "OK 12345 rules"), null for the empty 200 bodies that
 * several endpoints answer with.
 */
async function parseResponse<T>(response: Response): Promise<T> {
  const text = await response.text();
  if (text === "") return null as T;
  const contentType = response.headers.get("Content-Type") ?? "";
  if (contentType.includes("json")) {
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new DnsError("bad_response", "response was not valid JSON");
    }
  }
  return text.trim() as T;
}

/** Error body as a readable message (AdGuard answers 400s with plain text). */
async function responseMessage(response: Response, fallback: string): Promise<string> {
  try {
    const text = (await response.text()).trim();
    if (text) return text.length > 200 ? `${text.slice(0, 200)}…` : text;
  } catch {
    // Body unreadable; fall through.
  }
  return fallback;
}

function describeError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === "TimeoutError" || error.name === "AbortError") return "request timed out";
    return error.message;
  }
  return String(error);
}

function mapQueryEntry(raw: unknown): DnsQueryEntry {
  const entry = (raw ?? {}) as Record<string, unknown>;
  const question = (entry["question"] ?? {}) as Record<string, unknown>;
  const clientInfo = (entry["client_info"] ?? null) as Record<string, unknown> | null;
  return {
    time: strRequired(entry["time"]),
    client: strRequired(entry["client"]),
    clientName: clientInfo ? str(clientInfo["name"], null) : null,
    proto: str(entry["client_proto"], null),
    question: {
      name: strRequired(question["name"]),
      type: strRequired(question["type"]),
      class: strRequired(question["class"]),
    },
    status: strRequired(entry["status"]),
    reason: strRequired(entry["reason"]),
    answers: strArray(entry["answer"]),
    cached: bool(entry["cached"]),
    elapsedMs: typeof entry["elapsedMs"] === "number" ? entry["elapsedMs"] : 0,
    upstream: str(entry["upstream"], null),
    rules: mapRules(entry["rules"]),
    answerDnssec: str(entry["answer_dnssec"], null),
  };
}

function mapRules(value: unknown): Array<{ filterListId: number; text: string }> {
  return Array.isArray(value)
    ? value.map((rule) => {
        const item = (rule ?? {}) as Record<string, unknown>;
        return {
          filterListId: typeof item["filter_list_id"] === "number" ? item["filter_list_id"] : 0,
          text: strRequired(item["text"]),
        };
      })
    : [];
}

function mapFilterListArray(value: unknown): DnsFilterListInfo[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      const filter = (item ?? {}) as Record<string, unknown>;
      const url = str(filter["url"], null);
      if (!url) return null;
      return {
        url,
        name: str(filter["name"], null),
        enabled: filter["enabled"] !== false,
        rulesCount: typeof filter["rules_count"] === "number" ? filter["rules_count"] : 0,
        lastUpdated: str(filter["last_updated"], null),
        id: typeof filter["id"] === "number" ? filter["id"] : null,
      };
    })
    .filter((item): item is DnsFilterListInfo => item !== null);
}

function mapClient(name: string, raw: unknown): DnsClientInfo {
  const client = (raw ?? {}) as Record<string, unknown>;
  const safeSearch = (client["safe_search"] ?? {}) as Record<string, unknown>;
  const schedule = (client["blocked_services_schedule"] ?? {}) as Record<string, unknown>;
  return {
    name: strOr(client["name"], name),
    ids: strArray(client["ids"]),
    tags: strArray(client["tags"]),
    filteringEnabled: client["filtering_enabled"] !== false,
    useGlobalSettings: client["use_global_settings"] !== false,
    useGlobalBlockedServices: bool(client["use_global_blocked_services"]),
    safebrowsingEnabled: bool(client["safebrowsing_enabled"]),
    parentalEnabled: bool(client["parental_enabled"]),
    ignoreQuerylog: bool(client["ignore_querylog"]),
    ignoreStatistics: bool(client["ignore_statistics"]),
    upstreams: strArray(client["upstreams"]),
    upstreamsCacheEnabled: bool(client["upstreams_cache_enabled"]),
    upstreamsCacheSize: typeof client["upstreams_cache_size"] === "number" ? client["upstreams_cache_size"] : 0,
    safeSearch: {
      enabled: bool(safeSearch["enabled"]),
      bing: bool(safeSearch["bing"]),
      duckduckgo: bool(safeSearch["duckduckgo"]),
      ecosia: bool(safeSearch["ecosia"]),
      google: bool(safeSearch["google"]),
      pixabay: bool(safeSearch["pixabay"]),
      yandex: bool(safeSearch["yandex"]),
      youtube: bool(safeSearch["youtube"]),
    },
    blockedServices: strArray(client["blocked_services"]),
    blockedServicesTimeZone: strOr(schedule["time_zone"], "UTC"),
  };
}

/** DnsClientInfo → the client object shape the instance expects on writes. */
function clientToPayload(client: DnsClientInfo): Record<string, unknown> {
  return {
    name: client.name,
    ids: client.ids,
    tags: client.tags,
    filtering_enabled: client.filteringEnabled,
    use_global_settings: client.useGlobalSettings,
    use_global_blocked_services: client.useGlobalBlockedServices,
    safebrowsing_enabled: client.safebrowsingEnabled,
    parental_enabled: client.parentalEnabled,
    ignore_querylog: client.ignoreQuerylog,
    ignore_statistics: client.ignoreStatistics,
    upstreams: client.upstreams,
    upstreams_cache_enabled: client.upstreamsCacheEnabled,
    upstreams_cache_size: client.upstreamsCacheSize,
    safe_search: client.safeSearch,
    // The instance stores an empty service list as null, not [].
    blocked_services: client.blockedServices.length > 0 ? client.blockedServices : null,
    blocked_services_schedule: { time_zone: client.blockedServicesTimeZone },
  };
}
