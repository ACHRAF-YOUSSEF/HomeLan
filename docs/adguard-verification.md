# AdGuard Home API verification notes (Phase 3)

Verified live against `adguard/adguardhome:v1.0.2` (pinned; stable release of
2026-12-07; the compose pin should carry a digest at release time) running
locally on 2026-12-12. Everything here was observed with real requests against
a throwaway instance; nothing is inferred from documentation alone.

> **Why the legacy `/control/*` API.** The V2 API (`/api/dns`,
> `/api/dhcp`, `/api/tls`, ...) exists only as a draft in the v1.1.0 beta
> (`openapi/next.yaml` in the repo). The stable v1.0.2 image does **not** serve
> it — every `/api/*` route 404s. The adapter therefore targets the stable
> `/control/*` API, which the v1.0.2 UI itself uses. If a future AdGuard
> release promotes V2 to stable, the adapter's transport can be swapped
> without touching the `DnsProvider` interface.

## Auth

- `POST /control/login` with `{"name", "password"}` → `200`, sets
  `agh_session=<hex>` cookie (HttpOnly, SameSite=Lax, ~1 year). Wrong
  credentials → `401` with a plain-text body.
- All `/control/*` routes return `401` without a valid session.
- `POST /control/logout` → **405**; logout is `GET /control/logout` → `302`
  (the UI uses an `<a href>`), which invalidates the session cookie.
- The adapter stores username/password only in the 0600 config; it never
  persists the session cookie. A 401 mid-session means re-login (the adapter
  re-authenticates on the next call).

## Status and DNS info

- `GET /control/status` →
  `{version, language, dns_addresses, dns_port, http_port, protection_disabled_duration,
  start_time, protection_enabled, dhcp_available, running}`. `version` is the
  provider version reported to Homelan.
- `GET /control/dns_info` → full DNS settings (`upstream_dns[]`,
  `upstream_mode`, `bootstrap_dns[]`, `fallback_dns[]`, `blocking_mode`,
  `cache_size`, `cache_ttl_min/max`, `dnssec_enabled`, `protection_enabled`,
  `resolve_clients`, `edns_cs_enabled`, rate limits, TLS/DoH/DoQ ports...).
  `GET` only; `POST /control/dns_config` is the write counterpart (not used by
  Homelan in Phase 3 — global DNS config stays manual; per-client upstreams
  are managed via clients).

## Query log

- `GET /control/querylog` → `{data: [entry...]}`. Query params: `limit`
  (default 20 — Homelan pages with 500), `older_than` (RFC3339 cursor for
  pagination — returns entries strictly older than the cursor, verified),
  `search` (substring on domain/client), `reason` (**repeatable**, OR'd —
  verified). A `status` param exists in principle but the official UI never
  sends it — the UI's "Filtered/Unfiltered" selector is a **client-side**
  filter over reason groups — and passing it in live testing had no visible
  effect. Homelan therefore filters by `reason` server-side and maps
  reasons to status groups in its own layer; it never relies on the param.
- Entry shape (observed):
  `answer[]` (strings like `0.0.0.0`, `1.1.1.1`), `answer_dnssec`, `cached`,
  `client` (IP string), `client_info` (`{whois, name, disallowed_rule,
  disallowed}` — `name` is the matched persistent-client name, `null` when
  unmatched), `client_proto`, `elapsedMs`, `question` (`{class, name, type}` —
  lowercase type names: `A`, `AAAA`, `PTR`, ...), `reason`, `rules[]`
  (`{filter_list_id, text}`), `status` (`OK|NOERROR|NXDOMAIN|...`), `time`
  (RFC3339 with ns precision), `upstream` (string; absent for local answers).
- Reasons observed: `FilteredBlackList` (blocklist + user rules), `Rewrite`,
  `NotFilteredNotFound`, plus the UI's full set (`FilteredBlockedService`,
  `FilteredSafeBrowsing`, `FilteredParental`, `FilteredSafeSearch`,
  `FilteredBannedResponse`, `FilteredRateLimited`, `UpstreamTimeout`,
  `UpstreamInvalid`, `ProcessingFailed`, `RewrittenValid`, `RewrittenInvalid`,
  `Denied`...). Homelan maps known reasons and stores the rest verbatim.
- `POST /control/querylog_clear` → clears the log (used only when an operator
  asks; never automated).
- Retention: `GET/PUT /control/querylog/config` →
  `{enabled, interval (ms, default 7776000000 = 90 d), ignored[],
  ignored_enabled, anonymize_client_ip}`. Homelan does **not** change
  AdGuard's retention in Phase 3; ingestion keeps its own retention window
  in SQLite.

## Filtering (lists and rules)

- `GET /control/filtering/status` →
  `{filters: [{url, name, last_updated, id, rules_count, enabled}],
  whitelist_filters: [], user_rules: [...], interval, enabled}`.
  `user_rules` are the client-independent rules (filter_list_id 0).
  `interval` is the auto-update interval **in hours** (default 24 = daily;
  the UI's "custom interval, in hours" wording confirms the unit).
- `POST /control/filtering/add_url` `{url, name?, whitelist?}` → `"OK N rules"`.
- `POST /control/filtering/set_url` `{url, data: {name, url, enabled}, whitelist?}`
  (rename/enable/disable in place).
- `POST /control/filtering/remove_url` `{url, whitelist?}`.
- `POST /control/filtering/refresh` `{}` → `{updated: N}` — pulls upstream
  list updates now (the periodic interval keeps running).
- `GET /control/filtering/check_host?name=X&client=Y|IP` →
  `{reason, rules[], service_name, cname, ip_addrs}` — the **verification
  tool**: what would AdGuard do for this host/client right now. Used after
  every policy write to record sync state (audit §19 "verified per client").
- `POST /control/filtering/set_rules` `{"rules": [...]}` replaces **all**
  user rules (admission-list style). Homelan regenerates the full rule set
  from its own DB on every reconcile; client-scoped rules use
  `$client='<name>'` (single-quoted names verified; unquoted also works but
  quoting is safer). `$ctag=<tag>` rules verified for tag-scoped policies.

### Enforcement semantics observed 2026-12-12 (drives commit Q's design)

Verified with real `dig @127.0.0.1 -p 5553` queries against the running
instance and a throwaway `homelan-test-device` client:

- **Asynchronous application**: a `POST /control/filtering/set_rules` that
  returns `200` does NOT mean the rule is enforced yet — a query issued
  milliseconds later can still resolve (observed). Enforcement converged
  within ~1s in every run. Any consumer must poll (filtering status /
  `check_host`), not assume immediate effect. Commit Q's engine polls
  `set_rules` with backoff and verifies per-device with `check_host`.
- **Exceptions beat blocks regardless of order**: `@@||domain^` (whitelist)
  listed AFTER `||domain^` (block) for the same client wins — the response
  reason is `NotFilteredWhiteList` (never `NotFiltered`-only). So an allow
  entry always cancels a block entry for the same device even if the block
  is listed first: commit Q gives allow lists the same precedence across
  profiles.
- **`check_host` resolves clients by IP only**: the `client` parameter is
  matched against client IDs/IPs, NOT names — a name (or hostname) yields
  `NotFilteredNotFound`. Policy verification must pass the device's IP,
  never its name.
- Filtering-status reasons observed: `Filtered`, `NotFiltered`, `Denied`,
  `NotFilteredWhiteList`, `NotFilteredNotFound`.
- `PUT /control/filtering/status` `{"interval": N}` sets the auto-refresh
  interval **in hours** (integer).
- **Ownership guard rationale**: the user-rule slot (AdGuard's
  `filters.rewrite`, written via `set_rules`) is a single shared list. An
  operator's hand-written `||quoted-name-test.org^$client='...'` rule
  survives alongside Homelan's generated rules only if Homelan refuses to
  write when the slot holds rules it did not apply — commit Q refuses
  (outcome `refused`) rather than clobbering, and self-heals when its own
  rules are still in the slot.

## Clients

- `GET /control/clients` →
  `{clients: {<name>: <client>}, auto_clients: [{whois_info, ip, name, source}],
  supported_tags: [...]}`.
- Client object fields (observed): `name`, `ids[]` (IPs or CIDRs — plain-DNS
  clients are matched by IP; MAC-based matching needs AdGuard's DHCP, which
  Profile B does not use), `tags[]`, `upstreams[]`, `use_global_settings`,
  `use_global_blocked_services`, `filtering_enabled`, `safebrowsing_enabled`,
  `parental_enabled`, `safe_search{enabled, bing, duckduckgo, ecosia, google,
  pixabay, yandex, youtube}`, `blocked_services[]`,
  `blocked_services_schedule{time_zone}`, `ignore_querylog`,
  `ignore_statistics`, `upstreams_cache_enabled`, `upstreams_cache_size`.
- `POST /control/clients/add` `{name, ids[]}` → `200` empty body on success,
  `400` on duplicate name.
- `POST /control/clients/update` `{name: <original>, data: {<full client>}}` —
  the **wrapped** shape; a flat body fails with "updating client: empty name".
  Renaming via `name` + changed `data.name` works.
- `POST /control/clients/delete` `{name}`.
- `POST /control/clients/search` `{ip}` → matches by ClientID/ids, **not** by
  plain client IP in all cases — Homelan resolves clients by name, not search.

### Enforcement mechanisms verified end-to-end (queries from 172.17.0.1)

1. Persistent client with `ids:["172.17.0.1"]` → matched on plain DNS;
   querylog `client_info.name` shows the client name.
2. `$client=<name>` user rule → the query is blocked for that client only
   (negative control: untagged/unruled client resolves normally).
3. `$ctag=<tag>` rule → blocks for tagged clients.
4. Per-client `upstreams` + `use_global_settings:false` → that client's
   queries go to its own upstream (querylog `upstream` field proves it).
5. `filtering_enabled:false` → that client bypasses **all** filtering
   (global blocklist and user rules both bypassed — verified). Homelan will
   never set this on its own; it is an operator override.
6. CIDR ids (`172.17.0.0/16`) match queries from inside the range.

## Rewrites (local DNS records)

- `GET /control/rewrite/list` → a **plain array** `[{domain, answer, enabled}]`
  (verified; there is no wrapping object and no `enabled` flag on this
  response — the kill switch is a separate endpoint below).
- `POST /control/rewrite/add` `{domain, answer, enabled}` → `200` empty.
- `POST /control/rewrite/delete` `{domain, answer}` → `200` empty.
- `GET/PUT /control/rewrite/settings` `{enabled}` — the kill switch.
- Verified: a rewrite resolves to its answer (querylog reason `Rewrite`).

## Access list

- `GET /control/access/list` →
  `{allowed_clients, disallowed_clients, blocked_hosts[]}`.
- `POST /control/access/set` with the same three arrays (full replace).
  Default `blocked_hosts` = `["version.bind", "id.server", "hostname.bind"]`.

## Protection toggles (Phase 3 scope: read + surface, no writes)

- `POST /control/protection` `{enabled}` is the only way to toggle global
  protection (an empty body disables it — observed and restored). Homelan
  treats global protection as read-only in Phase 3 (operator controls it in
  the AdGuard UI).
- `GET/PUT /control/parental`, `/control/safebrowsing` → `{enabled}`.
- `GET/PUT /control/safesearch/settings` → `{enabled, bing, duckduckgo, ...}`.

## Blocked services catalog

- `GET /control/blocked_services/all` → `{blocked_services: [{id, name,
  icon_svg, category, ...}]}`.
- `GET /control/blocked_services/get` → `{schedule: {time_zone}, ids: []}`.
- `PUT /control/blocked_services/update` `{ids, schedule}`.

## Statistics (read-only; Homelan stores its own ingest counts)

- `GET /control/stats` → `{top_queried_domains[], top_clients[],
  top_blocked_domains[], top_upstreams[], hourly[{dns_queries,
  blocked_filtering}], num_dns_queries, num_blocked_filtering,
  num_replaced_safebrowsing, num_replaced_parental, num_replaced_safesearch}`.
- `GET/PUT /control/stats/config` →
  `{ignored[], interval (ms, default 86400000), enabled, ignored_enabled}`.

## Session/profile

- `GET /control/profile` → `{name, language, theme}`.
- `PUT /control/profile/update` `{name, theme}` (password change is
  `PUT /control/profile/update` with `password`+`old_password`; out of scope).

## Install (out of scope — documented)

- `POST /control/install/check_config`, `POST /control/install/configure`
  are the unauthenticated first-run wizard. `GET /control/install/info` →
  404 on v1.0.2 (exists only in betas). Homelan never installs AdGuard; it
  assumes an already-configured instance.

## DHCP (out of Profile B scope — documented)

`GET/POST /control/dhcp/*` exist (set_status, set_interface, set_v4_unit,
set_address_range, ...) but Profile B keeps DHCP on the TP-Link. Homelan's
DNS views never present DHCP controls.

## Pagination and cursor behaviour (verified)

- `querylog` paginates with `older_than=<time of oldest entry>`; entries come
  back newest-first. Homelan's ingest loop stores an ingest cursor and pages
  backwards; a full re-ingest after an AdGuard restart is idempotent because
  the ingest key is `(time, client, question.name, question.type, reason)`.