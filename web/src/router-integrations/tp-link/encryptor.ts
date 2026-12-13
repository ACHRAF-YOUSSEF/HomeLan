import { AesCbc, RsaChunkSigner, hmacSignChunks, randomNumericDigits, sha256Hex, AES_IV_LEN, AES_KEY_LEN } from "./crypto";

/**
 * State-machine port of the firmware encryptor (minified classes `ka` → alias
 * `di`, singleton accessor `Qa`) from the Archer AX12 / AX1500 web UI bundle
 * `update-store-B5mxx_Bs.js`. Behaviour reproduced exactly:
 *
 * - init(hash, seq, nHex, eHex): generate a fresh random numeric AES key+iv
 *   (16 decimal digits each — firmware `Ks()`), store RSA params + sequence.
 * - encrypt(payload, withAesKey): AES-CBC/PKCS7 the payload into base64, then
 *   build `sign` over 53-char slices of
 *     [`k=<key>&i=<iv>&` if withAesKey]`h=<hash>&s=<seq+ciphertextLen>`
 *   — note the firmware computes `s` as the numeric SUM `sequence + data.length`
 *   (`ka.encrypt` passes `this.sequence+r.length` through JS `+`), not as a
 *   concatenation; a mismatched `s` fails server-side signature validation and
 *   the router answers HTTP 403 (observed live on the Archer AX12).
 * - Signature algorithm (firmware `_getEncryptedSignature`):
 *   `withAesKey || !isSupport(GDPR) ? rsa.encrypt(slice) : HmacSHA256(slice,
 *   getAESFormattedKey())` — GDPR-certified units sign authenticated reads with
 *   HMAC-SHA256 keyed `k=<key>&i=<iv>`, never RSA. Verified live: RSA read
 *   signatures are rejected (HTTP 403) on a GDPR-certified device.
 * - REPLACE_HASH (firmware `encrypt`: `isSupport(REPLACE_HASH) && !withAesKey
 *   && token` → `hash = SHA256(ciphertext)`): SG-certified units re-hash every
 *   authenticated request from its current ciphertext; login bodies keep the
 *   init hash. `h=init` on a read is rejected live (HTTP 403). The gate is
 *   certification-driven (see {@link deriveSecurityProfile}); the constructor
 *   `replaceHash` option mirrors the firmware feature for direct construction.
 * - decrypt(base64): AES decryption of response envelopes.
 */

/**
 * Firmware `Ke` certification identifiers relevant to the FEATURE_MAP entries
 * this provider implements (enum decoded from the bundle; values match the
 * strings the live `/device_config?form=config` endpoint reports).
 */
export const Ke = {
  SG_L1_S2: "SG CLS L1 STAGE2",
  CE_RED: "EU CE RED",
  ATO_2436: "Brazil ANATEL",
  RG: "IMDA TS RG-SEC",
} as const;

/**
 * The three certification-gated security behaviours of the firmware's
 * FEATURE_MAP, resolved exactly like `Br.isSupport`: a feature is on iff the
 * device's certification list intersects the feature's allowed set.
 */
export interface TpLinkSecurityProfile {
  /** `13_rsa_pad_with_pkcs1_oaep` → [SG_L1_S2]: OAEP transport signatures. */
  oaep: boolean;
  /** `5_gdpr` → [SG_L1_S2, CE_RED, ATO_2436]: HMAC-SHA256 read signatures. */
  hmacReads: boolean;
  /** `12_replace_hash` → [SG_L1_S2]: per-request SHA256(ciphertext) hash. */
  replaceHash: boolean;
}

/**
 * Firmware behaviour for a device with no recognised certification
 * (`isSupport` returns false for every feature): v1.5 transport signatures,
 * RSA read signatures, stable init hash. Also the fallback when the
 * certification endpoint cannot be read.
 */
export const DEFAULT_SECURITY_PROFILE: TpLinkSecurityProfile = {
  oaep: false,
  hmacReads: false,
  replaceHash: false,
};

/** Firmware FEATURE_MAP intersections — see `Br.isSupport` in the bundle. */
export function deriveSecurityProfile(certification: readonly string[]): TpLinkSecurityProfile {
  const certs = new Set(certification);
  return {
    oaep: certs.has(Ke.SG_L1_S2),
    hmacReads: certs.has(Ke.SG_L1_S2) || certs.has(Ke.CE_RED) || certs.has(Ke.ATO_2436),
    replaceHash: certs.has(Ke.SG_L1_S2),
  };
}

export class TpLinkEncryptor {
  private key = "";
  private iv = "";
  private nHex = "";
  private eHex = "";
  private hash = "";
  private sequence = 0;
  private hasToken = false;

  private profile: TpLinkSecurityProfile;

  /**
   * Test seam: signer factory. The default builds a real {@link RsaChunkSigner}
   * with the padding the profile calls for; tests inject a capturing signer to
   * inspect the signInput without a privateDecrypt (which Bun refuses).
   */
  constructor(
    private readonly makeSigner: (nHex: string, eHex: string, oaep: boolean) => RsaChunkSigner = (n, e, oaep) =>
      new RsaChunkSigner(n, e, oaep ? "oaep" : "pkcs1"),
    options: { profile?: Partial<TpLinkSecurityProfile> } = {},
  ) {
    this.profile = { ...DEFAULT_SECURITY_PROFILE, ...options.profile };
  }

  /** Firmware `Qa.init` — called once with credentials-derived state. */
  init(hash: string, seq: number, nHex: string, eHex: string): void {
    this.key = randomNumericDigits(AES_KEY_LEN);
    this.iv = randomNumericDigits(AES_IV_LEN);
    this.nHex = nHex;
    this.eHex = eHex;
    this.hash = hash;
    this.sequence = seq;
  }

  /** Session marker: once a stok exists the firmware re-hashes per request. */
  setAuthenticated(authenticated: boolean): void {
    this.hasToken = authenticated;
  }

  /**
   * Applies a certification-derived profile (firmware `Br.isSupport` against
   * `deviceConfig.certification`). Partial patches merge onto the current
   * profile; the provider calls this once before the login POST.
   */
  configureSecurity(profile: Partial<TpLinkSecurityProfile>): void {
    this.profile = { ...this.profile, ...profile };
  }

  get securityProfile(): TpLinkSecurityProfile {
    return { ...this.profile };
  }

  /** Firmware `getAESFormattedKey()` — the HMAC key for GDPR read signatures. */
  getAESFormattedKey(): string {
    return `k=${this.key}&i=${this.iv}`;
  }

  get isReady(): boolean {
    return this.nHex !== "" && this.sequence !== 0;
  }

  /** Firmware `ka.encrypt` → `{}` until a sequence is set, else `{sign, data}`. */
  encrypt(payload: string, withAesKey = false): { sign: string; data: string } | Record<string, never> {
    if (!this.isReady) return {};
    const aes = new AesCbc(this.key, this.iv);
    const data = aes.encrypt(payload);
    // Firmware: `isSupport(REPLACE_HASH) && !withAesKey && token` → hash from
    // the current ciphertext. Login bodies (`withAesKey`) keep the init hash.
    if (this.profile.replaceHash && !withAesKey && this.hasToken) this.hash = sha256Hex(data);
    // `s` is the numeric sum sequence+dataLen (firmware `this.sequence+r.length`).
    const s = this.sequence + data.length;
    const signInput = withAesKey ? `k=${this.key}&i=${this.iv}&h=${this.hash}&s=${s}` : `h=${this.hash}&s=${s}`;
    // Firmware `_getEncryptedSignature`: GDPR branch signs authenticated reads
    // with HMAC keyed by the session AES key; everything else uses RSA.
    const sign =
      this.profile.hmacReads && !withAesKey
        ? hmacSignChunks(signInput, this.getAESFormattedKey())
        : this.makeSigner(this.nHex, this.eHex, this.profile.oaep).signChunks(signInput);
    return { sign, data };
  }

  decrypt(base64: string): string {
    return new AesCbc(this.key, this.iv).decrypt(base64);
  }
}