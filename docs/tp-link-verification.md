# TP-Link Archer protocol verification notes (Phase 7)

Verified live against the operator's **TP-Link Archer AX12**, firmware
`AX12v1_1.10.2_2026-06-18T02:32:20.931Z`, `ui-type=svr`, at
`http://192.168.0.1/` on 2026-12-13. Everything here comes from exactly two
sources, per audit §17.1:

1. the router's **own served web-UI bundle** (JS chunks crawled and analysed;
   every protocol symbol cited below is a minified name from that bundle —
   `update-store-B5mxx_Bs.js`, `dhcp-tOTPQ8rg.js`, `index-*.js`), and
2. **live read-only probes** of the device.

Nothing is inferred from third-party documentation. The administrator password
was supplied by the operator at runtime (diagnostics endpoint only) and is
never persisted by the provider; it does not appear in this document, in the
code, or in any test.

> **Why this document exists.** The TP-Link management protocol is
> undocumented and firmware-variable. The adapter (`web/src/router-integrations/tplink-archer.ts`)
> therefore pins every behaviour to an observable fact and reports anything it
> could not verify as `needs_testing` — never as working (audit §14.8).

## Transport (the LUCI-ish management interface)

- Every request is `POST /cgi-bin/luci/;stok=<token><path>`. Before login the
  token segment is empty (`;stok=`). Bodies are form-urlencoded; object
  values are JSON.stringify-ed, primitives stay raw (firmware `Us`/`Fo`,
  which percent-encodes both key and value).
- Pre-auth **whitelist** (firmware `tc`, reproduced verbatim in
  `luci-client.ts`): listed paths are sent plaintext; every other path is
  encrypted with the session encryptor (`rc`/needEncrypt logic). The
  encryption envelope is `{sign, data}` where `data` is base64 AES-CBC
  ciphertext and `sign` is the request signature.
- Encrypted responses wrap the real payload: envelope `{data: "<aes-base64>"}`
  is decrypted and re-parsed (firmware `Yl`).
- Error codes are normalised from `errorCode | error | errorcode |
  error_code` (firmware `Ql`); `errorCode === "timeout"` signals a
  reset/expired session (firmware `jl`).
- The firmware bundle is served **gzipped** — probes must decompress
  (`curl --compressed`), and the fingerprint page's `<meta name="version">`
  marker only parses after decompression.

## AES session cipher

- Firmware class `ou`: AES-128-CBC, PKCS7 padding, CryptoJS `toString()`
  base64, UTF-8 plaintext. Key and IV are **16 characters each** (decimal
  digits, firmware `Ks()`), generated fresh per `init`.
- `init(hash, seq, nHex, eHex)` stores the RSA transport key, the sequence
  number from `/login?form=auth`, and the login hash.

## Request signatures

- signInput (firmware `ka.encrypt`):
  `[k=<key>&i=<iv>&](withAesKey)h=<hash>&s=<seq + ciphertextLength>`
  — the `k=`/`i=` parts appear **only** for the login POST (`withAesKey`).
- **`s` is a numeric sum**, not a concatenation: the firmware computes
  `this.sequence + data.length` through JS `+`. A concatenated `s` fails
  server-side validation with HTTP 403 (observed live before the fix).
- Signature chunks are 53-char slices of signInput (firmware
  `_getEncryptedSignature`).
- Signature algorithm is **certification-gated** (see next section):
  - OAEP branch (firmware class `hp`, node-forge): RSA-OAEP with SHA-1,
    **inner-chunked** at `maxChunkSize = modulusBytes − 42`. On this device's
    512-bit transport modulus (128 hex) that is 22 bytes, so a 53-char slice
    becomes 22+22+9 — three blocks. Each block emits exactly k bytes → 2k
    lowercase hex, concatenated.
  - v1.5 branch (firmware static `cr`, jsencrypt): one PKCS#1 v1.5 block per
    53-char slice, zero-padded to the modulus length. **Ported but never
    live-verified** — this device's certification forces the OAEP branch (see
    below); no non-SG unit was available for testing. It only runs when the
    certification dictates it.
- The **password field** is always RSA PKCS#1 v1.5 with the key from
  `/login?form=keys` (this device: 1024-bit), never the OAEP transport key
  and never plaintext — plaintext is rejected with HTTP 403 (observed live).
  Firmware builds it via `de(password, encryptKey)` → static `cr.encrypt`.

## Security profile is certification-driven (the central discovery)

This device answers some requests only with signatures its certification
profile allows; wrong-profile signatures are rejected with HTTP 403. The
firmware resolves the profile at runtime:

- `GET/POST /device_config?form=config` (pre-auth whitelist) →
  `data.certification: string[]`. On this device:
  `["EU CE", "Egypt NTRA", "EU CE RED", "SG CLS L1 STAGE2"]`.
- Firmware `Br.isSupport(feature)` checks the FEATURE_MAP intersections:
  - `13_rsa_pad_with_pkcs1_oaep` → `[SG CLS L1 STAGE2]` → **OAEP transport
    signatures**
  - `5_gdpr` → `[SG CLS L1 STAGE2, EU CE RED, Brazil ANATEL]` → **HMAC-SHA256
    read signatures**
  - `12_replace_hash` → `[SG CLS L1 STAGE2]` → **per-request hash
    replacement**
- `deriveSecurityProfile()` in `encryptor.ts` mirrors exactly this
  intersection. Unavailable or unrecognised certification falls back to the
  firmware's empty-certification behaviour: v1.5 transport + RSA reads +
  stable hash. A certification-gated device then rejects the login with 403,
  which the provider reports honestly (with a hint when the certification
  itself could not be read).

### GDPR HMAC read signatures (verified live)

On GDPR-certified units, authenticated reads are signed with
**HMAC-SHA256**, not RSA (firmware `_getEncryptedSignature` GDPR branch):

- `sign = HMAC-SHA256(slice, key)` per 53-char slice of signInput, hex,
  concatenated; the HMAC key is `getAESFormattedKey()` =
  `k=<key>&i=<iv>` (lowercase-hex concat of the session key material).
- **RSA read signatures are rejected with HTTP 403** on this device (observed
  live — this was the discovery path: plaintext-whitelisted + cookie → 200,
  all-encrypted + RSA → 403, which isolated the signature algorithm as the
  variable).
- HMAC never applies to the login POST: `withAesKey` forces the RSA branch.

### REPLACE_HASH (verified live)

On REPLACE_HASH-certified units, every authenticated (non-login) request
re-hashes from its **current ciphertext**: `h = SHA256(data)` instead of the
init hash (firmware `encrypt`: `isSupport(REPLACE_HASH) && !withAesKey &&
token`). The `token` gate mirrors firmware `Ra.isValid()` = `!!token`.

- `h=<init hash>` on a read is rejected with HTTP 403 (observed live).
- The **login body keeps the init hash** — `!withAesKey` excludes it — even
  on REPLACE_HASH units. The init hash is `SHA256("admin" + password)`
  (firmware `Fn()` hardcodes the `admin` account prefix, so the configured
  `username` is informational only).
- Node `createHmac` reproduces the firmware's `HmacSHA256` byte-for-byte
  (verified live).

## Login handshake (verified live, end-to-end through the adapter)

1. `POST /login?form=auth` (plaintext) → `{seq, key: [n, e]}` — the RSA
   **transport** key (512-bit on this device) and sequence number.
2. `POST /login?form=keys` (plaintext) → `{password: [n, e], mode: "router"}`
   — the RSA key for the **password field** (1024-bit here).
3. `POST /device_config?form=config` (plaintext) → `certification[]` →
   security profile (previous section).
4. `POST /login?form=login` (encrypted, `withAesKey`): body
   `{password: <v1.5 RSA>, operation: "login"}` — **no `confirm` field**
   (firmware `qn()`/`Fo()` drop it on the first attempt; `confirm:true` only
   appears on the retry after a user-conflict prompt). Signature: OAEP over
   `k=<key>&i=<iv>&h=<sha256(admin+pw)>&s=<seq+len>`.
   → HTTP 200, envelope `{success, data: <aes>}` decrypting to
   `{stok, ...}`, **plus `set-cookie: sysauth=<32 hex>`**.
5. Without the sysauth cookie the response is an unprocessed
   `{"data":""}` (HTTP 200) — see cookie auth below.

Verified field notes: `enable_rec=false` on `/login?form=password` (no
vercode on this unit); wrong passwords surface the router's own
`errorCode` ("login password is wrong").

## Cookie authentication (verified live — the second discovery)

The router authenticates encrypted reads by the **`sysauth` session cookie
together with the URL stok** — the stok alone is not sufficient:

- stok + correct HMAC signature but **no cookie** → unprocessed
  `{"data":""}` envelope with HTTP 200 (observed live).
- The adapter therefore captures `sysauth` from the login response's
  `set-cookie` and sends `Cookie: sysauth=<value>` on every subsequent
  request. Login without the cookie being issued is a hard
  `bad_response` error — reads cannot work without it.
- No cookies are sent pre-auth (firmware parity).

## Endpoints and operations (bundle-pinned, live-probed)

Operations come from the firmware chunks — they are **not** uniform:

| Endpoint | Operation | Status |
|---|---|---|
| `/admin/dhcps?form=client` | **`load`** (dhcp chunk `t.load(i)`) | **verified live** |
| `/admin/dhcps?form=setting` | `read` | reachable (200); field semantics `needs_testing` |
| `/admin/imb?form=client_list` | `read` (`$.read(Je)`) | reachable (200, rows returned); field mapping `needs_testing` (bundle-only knowledge) |
| `/admin/access_control?form=mode` | `read` | reachable; semantics `needs_testing` |
| `/admin/access_control?form=black_list` | `load` | reachable; semantics `needs_testing` |
| `/admin/system?form=logout` | — | session teardown (best-effort) |

DHCP client-list rows (live-verified shape):
`{leasetime: "0:05:00", name: "testphone", macaddr: "AA-BB-CC-DD-EE-FF",
ipaddr: "192.168.0.77"}` — note the **dash-separated uppercase MAC** in
`macaddr` (normalized to colon form by the adapter) and the lowercase
`name`/`ipaddr` fields. `operation: "read"` on the client form does **not**
return the list — `load` does (bundle-pinned, confirmed live).

## Fingerprint

- `GET /webpages/index.html` → gzip-served HTML with
  `<meta name="version" content="AX12v1_1.10.2_...">` and
  `<meta name="ui-type" content="svr">`. Other firmware builds embed
  `version=...&ui-type=...` inside a content attribute — the parser accepts
  both marker shapes.
- `POST /login?form=get_deviceInfo` (plaintext) → `{model: "Archer AX12"}`
  (no firmware version on this build). The merge is per-field: one probe's
  nulls must never clobber the other's values.

## Live verification run (2026-12-13, through the adapter's diagnostics)

`POST /api/v1/router/diagnostics` with the operator password, full encrypted
handshake over the wired provider code:

- `authenticated: true` — certification → profile → OAEP login → sysauth
  capture all worked through the source.
- `clients_dhcp`: **verified** — 15 entries returned; `ipaddr`/`macaddr`/
  `name` mapping confirmed against the device.
- `clients_imb`: needs_testing — 10 entries returned; mapping unconfirmed.
- `dhcp_setting`, `ac_mode`, `ac_black_list`: reachable, needs_testing.
- `vercode_state`: verified (`enable_rec=false`); `preauth_keys`: verified
  (`mode=router, exponent=010001`).
- Summary: 7 verified / 5 needs_testing / 1 unsupported / **0 errors**.

## What remains unverified (and stays behind honesty gates)

1. **v1.5 transport signatures** — ported from the bundle but no non-SG
   unit exists to test against; only runs when certification dictates.
2. **imb client-list field mapping** — rows come back but field names are
   bundle-only; stays `needs_testing`.
3. **Access-control write shapes** (`insert`/`remove`/mode switches) —
   bundle-derived, never probed: a failed probe is still a real write
   attempt against production access control. `ac_mode_switch` is reported
   `unsupported` (not implemented) on purpose.
4. **The write path itself** — gated behind the `enableFirewallControl`
   opt-in and audit §17.3 (admin approval + preview + validation + rollback +
   audit). Reads are verified in-code (§17.1 satisfied), but the operator
   decided 2026-12-13 to **keep the router read-only for now**; the opt-in
   can be enabled later from connection settings.
5. **Per-client traffic statistics** — this firmware exposes none through
   any interface we could verify; `getTraffic()` refuses with
   `unsupported_operation`, and the UI states the capture-source limits
   honestly (audit §18).

## Test-suite notes (audit §20)

No test requires this router or any live device: the suite mocks fetch and
pins the protocol facts above (OAEP chunking at 512-bit moduli, HMAC read
signatures recomputed with `createHmac`, REPLACE_HASH gating incl. the
`!withAesKey` login exception, cookie propagation, the `load` operation,
`macaddr` normalisation, and the certification→profile matrix). Bun refuses
v1.5 `privateDecrypt`, so content-level assertions read the capture seam's
signInput plaintext; the real primitive's shape is pinned structurally and
its correctness by this live run.