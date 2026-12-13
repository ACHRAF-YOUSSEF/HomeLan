# Phase 7 — ZKTeco attendance: status (commits AE, AF)

Recorded at HEAD `1c9560c` (`main`), 2026-12-13. Phase scope from audit
§13: *model identification with the user; provider adapter (documented
protocols only); attendance sync + history + export; strict ACL + audit*.
Phase exit criterion from audit §19: *tested against the actual terminal
**or explicitly marked untested***.

Status: **the export slice ships complete and tested; the rest is
environment-blocked on hardware we do not have.** No ZKTeco model has been
identified with the user yet, and audit §19 permits adapters only for
documented protocols of an identified model — so this phase ships the
foundation the audit plans ("provider interface + stubs until model
identified") and nothing that pretends to talk to a terminal. Everything
below is **explicitly marked untested against real hardware**, which the
exit criterion allows.

## What shipped

**Commit AE `5614599` — attendance foundation** (migration 012)
- `attendance_devices(id, model, host, port, status)` and
  `attendance_events(id, device_id, record_ref, at)` per audit §12, kept
  strictly separate from network telemetry; events cascade on device
  deletion (`PRAGMA foreign_keys = ON`). Privacy invariants (§14.6) held
  by shape: no biometric column exists anywhere in the schema or the API;
  `record_ref` is a JSON pointer, never a raw payload; deletion of a
  terminal deletes its punch history.
- `src/zkteco-integrations/`: the `ZKTecoProvider` interface
  (`testConnection` + `pullRecords`, punch pointers only) and
  `ZKTecoStubProvider` — every operation refuses with one honest, named
  reason. The seam is real and testable while the protocol layer is empty.
- `AttendanceRepo`: registration (status starts `unknown` — nothing
  observed), status transitions, transactional event insertion, cursor +
  limit paging newest-first, corrupt `record_ref` surfaced as
  `{raw, corrupt:true}` rather than dropped.
- `ZKTecoService` + API: `GET /zkteco` (honest status: `implemented:false`
  + the named reason), `GET/POST /zkteco/devices`,
  `DELETE /zkteco/devices/:id`, `GET .../events`, `POST .../test`. Probes
  fail with the named gap (501 `unsupported_operation`); the audit entry
  records the attempt either way, and our refusal never touches the
  terminal's status. Strict v1 body schemas; `ZKTecoError` maps to its own
  codes (`zkteco_auth_required`/`zkteco_unreachable`), never confused with
  dashboard session expiry.
- ACL (audit §14.6, strict): reads are viewer-level **except punch
  records — operator even to read** (personal data); all writes operator.
  Every act audited (`zkteco_device_add`/`_remove`/`_test`).
- No frontend view: nothing real to show until a model is identified.

**Commit AF `1c9560c` — attendance export** (audit §12: export =
JSON/CSV per entity)
- `GET /api(/v1)/zkteco/devices/:id/events/export?format=json|csv`:
  one terminal's punch history, newest first. JSON is a file envelope
  (device, exportedAt, count, total, truncated, events); CSV is RFC4180
  with quoted pointer cells. Both are attachment downloads with
  `Cache-Control: no-store` — personal data never sits in a cache.
- Truncation is loud, never silent: when the cap (default 10k) bites, the
  oldest records are omitted and the export says so (flag + counts in
  JSON, trailing `#` comment in CSV, and the audit entry itself). An
  export never pretends to be the whole history.
- Exporting is access to personal data: audited (`zkteco_events_export`)
  and operator-level (inherits the events ACL rule; viewer 403s).
- `v1Dispatch` now passes attachment responses through untouched — the
  `{data}` envelope meant for RPC replies would corrupt a download
  artifact and drop its `Content-Disposition`.

**Verification** (both commits): 408 tests pass, `tsc --noEmit` clean,
`build:web` clean. Live smoke tests verified status/register/probe-501/
events/400s/remove and export JSON+CSV+headers against running instances.
No test requires a live device or router (audit §20).

## What is NOT done (and why)

1. **Model identification** — needs the user. No ZKTeco device/model has
   been named; the audit puts identification *before* any adapter.
2. **Provider adapter** — blocked on (1). Only documented protocols of an
   identified model are permitted (§19); the stub refuses everything
   until then, honestly.
3. **Attendance sync + history population** — blocked on (2): there is
   nothing to sync from. The schema, repo, paging and export are ready;
   they have only ever seen test data.
4. **Frontend view** — deliberately deferred: a view over an unimplemented
   integration would be a UI for a lie. It comes with (2)/(3).

## Environment-blocked items carried from earlier phases

- ~~TP-Link diagnostics + write-path verification (Phase 6, commit AD)~~
  **Resolved 2026-12-13** — the operator shared URL + credentials; the
  protocol was reverse-engineered from the router's own bundle and verified
  live through the adapter (OAEP login, GDPR HMAC reads, REPLACE_HASH,
  sysauth cookie auth, `load` operation). Reads now verify in-code
  (§17.1 satisfied): full protocol notes in `docs/tp-link-verification.md`.
  The write path stays gated behind the `enableFirewallControl` opt-in and
  §17.3's approval flow — the opt-in proposal is unblocked and awaits the
  operator's explicit decision.
- Real-LAN office inventory accuracy (Phase 6 exit criterion).

## Next

- **User-side (the only unblockers):** identify the ZKTeco model; decide
  whether to enable the TP-Link router-write opt-in (reads are verified).
- **When a model is identified:** implement the adapter against its
  documented protocol, wire `pullRecords` into a sync path with ref-based
  dedup (the repo is deliberately a dumb sink — dedup is the sync's job),
  populate history, then build the frontend view. Test against the actual
  terminal or mark untested per §19.