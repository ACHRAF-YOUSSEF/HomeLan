# Phase 6 — Office LAN: status (commits AA, AB, AC, AD)

Recorded at HEAD `972c483` (`main`), 2026-12-13. Phase exit criterion from
audit §19: *office inventory accurate on the real LAN* — **not met**: the
inventory software is complete and tested, but "accurate on the real LAN"
requires probing the user's actual network, which is environment-blocked
(same class as Phase 5's detector verdicts — the mechanism ships verified
in software, unverified on the target hardware). Everything else the phase
planned shipped: announcements, bounded office probing, the derived
resources view, and the TP-Link write path with the full §17.3 approval
flow (code-complete, shipped **disabled by default**).

## What shipped

**Commit AA `60b2c30` — announcements** (migration 011)
The dashboard's broadcast medium, DB-backed per audit §12:
`announcements(id, title, body, audience JSON, author, created_at,
expires_at)`; `AnnouncementRepo.listFor(role)` filters server-side by the
caller's role, `listAll()` is the admin view; `/api/v1/announcements` GET is
viewer-level, POST/DELETE fall through `minRoleFor` to admin; handler
enforces title/body presence + length caps, audience members must be `all`
or a known role, expiry must parse and be in the future; `announcement_create`
/ `announcement_delete` audited; `announcements_changed` WS event (clients
refetch). Expired records stay visible until deleted (so the medium can
always be cleaned up) and are rendered dimmed. Frontend: overview gains an
announcements card — active list, admin-only expired section with deletes,
admin composer with audience checkboxes; bootstrap learns the caller's role
from `/api/v1/auth/check`.

**Commit AB `12c12e0` — office service probing**
Operator-triggered inventory on top of the engine's `ports()` — no engine
changes, one bounded call per host against a curated preset: the 13-port
office preset (printer 515/631/9100, SMB 139/445, RDP 3389, VNC 5900, SSH
22, MySQL/PostgreSQL/MSSQL/MongoDB/Redis), well under the engine's 64-port
cap. `POST /api/v1/office/probe` (operator level) takes explicit hosts
(≤32, validated) or probes every known device (≤64, truncated honestly);
8-at-a-time concurrency; per-host engine failures recorded per host; a
total engine outage propagates as the engine's own honest 503, never a wall
of fake zeros. Persistence merges, never discards: open ports union into
`open_ports`; explicit IPv4 targets that are unknown get an honest
placeholder row (never seen, no MAC). `officeHintsFor()` labels open ports;
`officeRolesFor()` aggregates them into role suggestions **with their
evidence ports** — an open port is evidence, never proof (audit §14.8:
suggestions never categorize a device).

**Commit AC `da4b108` — office resources API + Office view**
The read side, derived at request time — nothing is stored as a
categorization: `deriveOfficeResources()` (pure, fixture-tested) turns every
device with ≥1 open office-preset port into an `OfficeResource` carrying
role suggestions with evidence ports, per-port hints, and the category
exactly as the operator left it; strongest evidence first, IPv4 order
breaks ties. `GET /api/v1/office/resources` (viewer-level) returns the
derived list; empty is stated as empty, never fabricated. Frontend: new
Office view (nav between Security and Audit) with a probe card
(operator/admin; scope + preset always shown; per-host results with
failures stated as failures), resource cards with suggestion chips +
evidence tooltips, and an explicit "how to read this list" honesty panel;
`inventory_changed` refreshes the derived list so probe/scan evidence never
lags.

**Commit AD `972c483` — staged router-write workflow** (preview → approve
→ apply → verify → rollback)
The write path audit §17.3 demands, shipped **disabled by default** per
§17.1 (no writes until reads verify on real hardware):

- `RouterWriteService`: the gate is `ready` only when all three hold — a
  router is configured, the `enableFirewallControl` opt-in is on, and a
  diagnostics run **this server session** authenticated with zero error
  checks (`RouterManager` retains the last report in memory only and clears
  it on any configuration change; there is no persisted "verified" flag to
  age out dishonestly). Every unmet precondition is named in `reasons`.
- Preview issues a single-use UUID token (TTL 10 min, injectable for tests)
  and states the plan in prose; approve is a separate explicit act
  (`approve` must be literally `true`); apply consumes the token, executes
  through `ControlService.setInternetAccess` (so protected devices, the
  gateway guard, audit, store state and broadcasts hold), verifies against
  the router's own read-back via the new optional
  `RouterProvider.readAccessState()`, and rolls back (inverse operation)
  when the read-back contradicts a reported-success write. A provider
  without a read-back never yields a claimed "verified" — only an honest
  `verified: null` + `rollback: "unavailable"`. Apply always answers 200
  with the honest `RouterWriteApplyResult`; failures are part of the report,
  not transport errors.
- Every step — including refusals and expired tokens — is audited
  (`router_write_preview/approve/apply/rollback …`), and the control
  plane's own audit (`block_internet …`) sits alongside.
- API: `GET /api/v1/router/writes` is viewer-level (gate state carries no
  secrets); preview/approve/apply are admin-only via the `minRoleFor`
  router fall-through; strict zod body schemas at the v1 boundary.
- The TP-Link provider implements `readAccessState()` from the existing
  blacklist/mode reads — read-only; the write path itself is never probed.
- Dashboard: the Router view gains an admin-only write-path card — gate
  state with reasons, preview → approve → apply flow, result badges, state
  surviving live re-renders via module state.

## Verification actually run

- `bun test`: **390 pass / 0 fail** across 20 files (baseline 374 at
  `da4b108` + 15 `router-write-service.test.ts` unit tests + 1 new e2e
  test; RBAC assertions added to the viewer and operator e2e cases). The
  unit suite covers: ship-disabled gate + every reason; opt-in-off;
  unauthenticated/erroring diagnostics; unknown-device 404 / protected
  target 409 / bad action 400; token+audit on preview with *nothing*
  executed; double-approve 409; apply-before-approve 409; gate refusal 409
  (audited, token survives); block and unblock happy paths with verified
  read-back; no-read-back honesty (`verified: null`, rollback
  `unavailable`); provider lying about a write → rollback attempted+ok,
  audited; provider refusal → honest failure, token consumed, state
  untouched; token expiry; token single-use.
- Live smoke test against a running instance: gate read (all three reasons
  named), bogus-token 404, `approve: false` refused, apply routing, and
  `teleport` rejected at the schema boundary — all honest, all matching
  the unit-test semantics.
- `bunx tsc --noEmit`: clean. `bun run build:web`: clean (main.js
  165.65 KB).
- Cargo workspace: **untouched this phase** (AB reuses the engine's
  existing `ports()`; no engine changes) — still 129 tests green at the
  Phase 5 state; not re-run since nothing in the workspace changed.

## Unfinished work (audit §19 honesty rule)

1. **TP-Link AX1500 hardware verification** (audit §17) — still blocked on
   the user's router URL/credentials. Consequences: the write gate can
   never open yet; `readAccessState()`'s blacklist/mode reads are
   unverified on the real device; the whole write path is code-complete
   but disabled. This is the phase's headline blocker, by design: §17.1
   forbids writes until reads verify on real hardware.
2. **Office inventory "accurate on the real LAN"** — the exit criterion
   proper. The probe preset, merge semantics, and derived resources are
   fixture-tested, but a real LAN has printers that eat probes, NASes that
   filter by source, and hosts that answer differently than expected. The
   Office view says what is evidence and what is a suggestion; nobody has
   seen it run on the target network yet.
3. **Probing depends on the engine being up** — the engine's `ports()`
   needs the compose stack on the user's LAN (real-capture/NET_RAW
   verification still open since Phase 4). Without it, `office/probe`
   fails honestly (503 `engine_unreachable`), which the e2e suite pins.
4. **The office preset is curated (13 ports), not comprehensive.** A
   device serving an unlisted service is invisible to this view; port
   knowledge is static (no banner grabbing beyond what the engine's
   existing probe records).
5. **Announcements are dashboard-only by design** — DB-backed with
   audience filtering, but no email/webhook delivery (audit §12 scopes
   Phase 6 that way). Expired records persist until deleted; that is
   stated in the UI, not hidden.
6. **The write path supports block/unblock only.** Finer router control
   (QoS, port forwarding, per-schedule rules) is out of scope; schedules
   exist in the control plane but no write path stages them to the router.
7. **No committed pcap fixtures** (carried from Phase 4); the office
   probe's per-host failure recording is tested against stubs, not real
   unresponsive hardware.

## Next

- **Phase 6 exit, environment-blocked items:** TP-Link diagnostics +
  verification on the user's AX1500 (gates the write path), office probe
  run on the user's LAN (gates the exit criterion). Both need the user's
  network and credentials — nothing further can be built against them.
- **Phase 7 — ZKTeco:** model identification with the user first (audit
  §19), provider adapter for documented protocols only, attendance sync +
  history + export, strict ACL + audit; exit criterion explicitly allows
  "tested against the actual terminal **or explicitly marked untested**".