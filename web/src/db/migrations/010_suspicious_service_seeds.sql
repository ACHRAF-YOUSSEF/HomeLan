-- 010_suspicious_service_seeds.sql — Phase 5 (commit Y): the curated
-- suspicious-service flag the security loop's service detector reads.
--
-- service_seeds was a pure label dictionary (migration 004: "labels only —
-- a seed is a hint for the operator, never proof"). This adds one curated
-- column on top: `suspicious`, marking the small set of TCP services whose
-- exposure on the LAN is worth an alert — plaintext remote logins,
-- plaintext-credential file transfer, legacy sharing protocols, and daemons
-- that are unauthenticated by default.
--
-- The curation is deliberately tight (audit §14.8: findings must never
-- overclaim). Flagged: ftp (plaintext credentials), telnet (plaintext
-- remote login — the seed's own description calls it a risk finding),
-- netbios-ssn (legacy Windows sharing), pptp (legacy, weak crypto), docker
-- (plaintext, unauthenticated by default — the seed description says to
-- treat an open port as a finding). Deliberately NOT flagged: smb, rdp,
-- msrpc, mongodb, vnc, ipmi, nfs — normal on home/office LANs, and their
-- descriptions ask for verification, not alarm.
--
-- Additive ALTER (no rebuild): the column carries a default so existing
-- rows keep it; service_seeds is read-only reference data with no child
-- tables, so foreign keys are unaffected.

ALTER TABLE service_seeds ADD COLUMN suspicious INTEGER NOT NULL DEFAULT 0;

UPDATE service_seeds SET suspicious = 1
 WHERE protocol = 'tcp' AND port IN (21, 23, 139, 1723, 2375);