-- 007_dns_policies.sql — Phase 3 (commit Q): the policy store + DNS sync state.
--
-- SQLite is the AUTHORITATIVE policy store; the DNS instance (and later the
-- router) are enforcement adapters (audit §12/§258). A reconciliation job
-- converges adapters to policy and records the outcome in dns_sync_state;
-- every policy mutation bumps a revision counter and appends a history row
-- in the same transaction, so "policy changed since last sync" is always
-- decidable and every change is traceable.
--
-- Policy semantics baked into the engine (services/dns-policy.ts), stated
-- here so the schema and the behaviour never drift apart:
--   * a dns_profile spec carries bare domains in blockDomains/allowDomains;
--     the engine normalizes each to AdGuard rule syntax (||domain^ matching
--     the domain and all subdomains) and scopes it to the assigned client;
--   * assignments are a UNION of block domains per target device; an allow
--     domain on ANY active profile excludes it (allow wins across profiles);
--   * priority orders the emitted rules deterministically (the union makes
--     it semantic-free today; schedule/restriction kinds will need it);
--   * kinds: only 'dns_profile' is enforced and only it is accepted by the
--     API today. 'schedule' and 'restriction' stay in the enum because the
--     audit fixes it (audit §12); the API answers them honestly with 501
--     until their engines exist — nothing is silently accepted.
--
-- policy_assignments.target_id is polymorphic (devices.id or
-- device_groups.id) and therefore carries no DB-level FK: the repo validates
-- the target exists at write time, and the engine skips (and reports) an
-- assignment whose target went away — a dangling assignment is visible
-- state, never a silent drop.
--
-- dns_sync_state deviates from the audit sketch in one deliberate way:
-- applied_rules_json records the exact user rules Homelan last sent. The
-- instance's user-rule slot is replaced wholesale on every sync (admission-
-- list style), so without this record Homelan could not tell its own rules
-- from rules an operator wrote by hand — and would either clobber manual
-- rules or refuse to converge. With it, the engine enforces an ownership
-- contract: it only ever writes the slot when it is empty or contains
-- exactly what Homelan wrote last (see the sync guard).

CREATE TABLE policies (
  id         TEXT PRIMARY KEY,                  -- UUID
  kind       TEXT NOT NULL CHECK (kind IN ('dns_profile', 'schedule', 'restriction')),
  name       TEXT NOT NULL,
  spec_json  TEXT NOT NULL,                     -- kind-specific spec (dns_profile: DnsProfileSpec)
  created_by TEXT,                              -- username (null for system-created)
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE policy_assignments (
  policy_id   TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('device', 'group')),
  target_id   TEXT NOT NULL,                    -- devices.id | device_groups.id (validated at write)
  priority    INTEGER NOT NULL DEFAULT 0,
  valid_from  TEXT,                             -- NULL = unbounded; RFC3339 strings
  valid_until TEXT,
  PRIMARY KEY (policy_id, target_type, target_id)
);
CREATE INDEX idx_policy_assignments_target ON policy_assignments(target_type, target_id);

-- Policy change trail: one row per mutation with a before/after diff.
-- (The app-level audit stream in audit_logs stays separate — this is the
-- policy-specific history the audit §12 schema asks for.)
--
-- policy_id deliberately carries NO foreign key: the trail of a DELETED
-- policy is precisely what history is for, and an ON DELETE CASCADE here
-- would erase it along with the policy. Rows outliving their policy are
-- the documented behavior, not orphan damage.
CREATE TABLE policy_history (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id TEXT NOT NULL,                      -- no FK: history outlives the policy
  action    TEXT NOT NULL CHECK (action IN ('created', 'updated', 'deleted')),
  actor     TEXT NOT NULL,
  diff_json TEXT,                               -- JSON {before?, after?}
  at        TEXT NOT NULL
);
CREATE INDEX idx_policy_history_policy ON policy_history(policy_id);

-- Reconciliation state per registered DNS instance: the revision last
-- successfully synced, when, the outcome, and the rules Homelan last sent
-- (the ownership guard's reference — see header).
CREATE TABLE dns_sync_state (
  provider_id        INTEGER PRIMARY KEY REFERENCES dns_providers(id) ON DELETE CASCADE,
  policy_revision    INTEGER NOT NULL DEFAULT 0,
  last_sync_at       TEXT,
  status             TEXT NOT NULL DEFAULT 'never' CHECK (status IN ('never', 'synced', 'failed', 'skipped')),
  error              TEXT,
  applied_rules_json TEXT                       -- JSON array of the exact rules last written
);