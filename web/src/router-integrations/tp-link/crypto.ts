import type { KeyObject } from "node:crypto";
import { constants, createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey, publicEncrypt, randomInt } from "node:crypto";

/**
 * Crypto primitives for the TP-Link Archer management interface, ported 1:1
 * from the firmware's own JavaScript (`update-store-*.js`, minified classes
 * `ou` [AES], `fi`/`cr`+`hp` [RSA], `Ks` [key generation]) on an Archer AX12
 * running firmware `AX12v1_1.10.2`, `ui-type=svr`. Every constant below is
 * traced to its source in the firmware bundle; nothing here is invented.
 */

// ---------------------------------------------------------------------------
// Key/iv generation (firmware: function Ks(e) -> e random digits from su(0,9))
// ---------------------------------------------------------------------------

/** Random string of `length` decimal digits — mirrors firmware `Ks()` exactly. */
export function randomNumericDigits(length: number): string {
  let out = "";
  for (let i = 0; i < length; i += 1) out += String(randomInt(0, 10));
  return out;
}

/** Firmware constants: AES key = 16 chars, IV = 16 chars (AES-128-CBC). */
export const AES_KEY_LEN = 16;
export const AES_IV_LEN = 16;
/**
 * Outer signature chunking: firmware `_getEncryptedSignature` slices the
 * signInput into SIGNATURE_OFFSET=53-char pieces before RSA.
 */
export const SIGNATURE_CHUNK = 53;

/**
 * node-forge OAEP-SHA1 overhead = 2*hashLen + 2 = 2*20 + 2 = 42 bytes.
 * Firmware `hp.maxChunkSize` = bitLength/8 − 42, so each OAEP block carries at
 * most k−42 plaintext bytes (k = modulus bytes). For the 512-bit transport
 * key maxChunkSize = 22, which is why a 53-char outer slice splits 22+22+9.
 */
const OAEP_SHA1_OVERHEAD = 2 * 20 + 2;

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/**
 * Firmware GDPR read-signature branch (`_getEncryptedSignature`): when the
 * device carries a GDPR certification (`5_gdpr` → [SG_L1_S2, CE_RED,
 * ATO_2436]) and the request is NOT a `withAesKey` login, `sign` is not RSA at
 * all — it is HMAC-SHA256 over the same 53-char slices of the signInput, keyed
 * with the session's AES formatted key (`k=<key>&i=<iv>`, firmware
 * `getAESFormattedKey()`), concatenated as lowercase hex. Verified live on the
 * Archer AX12: RSA read signatures are rejected with HTTP 403 on this branch,
 * per-slice HMAC is accepted.
 */
export function hmacSignChunks(signInput: string, key: string): string {
  let out = "";
  for (let i = 0; i < signInput.length; i += SIGNATURE_CHUNK) {
    out += createHmac("sha256", key).update(signInput.slice(i, i + SIGNATURE_CHUNK)).digest("hex");
  }
  return out;
}

// ---------------------------------------------------------------------------
// AES-128-CBC / PKCS7 (firmware class `ou`: CryptoJS mode=CBC pad=Pkcs7,
// key+iv parsed as UTF-8 strings of exactly 16 characters)
// ---------------------------------------------------------------------------

export class AesCbc {
  constructor(
    readonly key: string,
    readonly iv: string,
  ) {
    if (key.length !== AES_KEY_LEN || iv.length !== AES_IV_LEN) {
      throw new Error(`TP-Link AES key/iv must be ${AES_KEY_LEN} chars each`);
    }
  }

  /** Returns base64 ciphertext — same representation as CryptoJS toString(). */
  encrypt(plaintext: string): string {
    const cipher = createCipheriv("aes-128-cbc", Buffer.from(this.key, "ascii"), Buffer.from(this.iv, "ascii"));
    return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]).toString("base64");
  }

  decrypt(base64: string): string {
    const decipher = createDecipheriv("aes-128-cbc", Buffer.from(this.key, "ascii"), Buffer.from(this.iv, "ascii"));
    return Buffer.concat([decipher.update(Buffer.from(base64, "base64")), decipher.final()]).toString("utf8");
  }
}

// ---------------------------------------------------------------------------
// RSA (firmware classes `hp` [node-forge OAEP] + static `cr` [jsencrypt v1.5];
// dispatch: Br.isSupport("13_rsa_pad_with_pkcs1_oaep"))
// ---------------------------------------------------------------------------

/** Builds an RSA public key from the raw hex modulus/exponent the router sends. */
function rsaPublicKey(nHex: string, eHex: string): KeyObject {
  // Bun's bundled node typings model JsonWebKey loosely (base64url fields as
  // numbers); the object below is exactly what node/crypto accepts at runtime.
  const options = {
    key: { kty: "RSA", n: toBase64Url(nHex), e: toBase64Url(eHex) },
    format: "jwk",
  } as unknown as Parameters<typeof createPublicKey>[0];
  return createPublicKey(options);
}

function toBase64Url(hex: string): string {
  return Buffer.from(hex, "hex").toString("base64url");
}

/**
 * Bit length of the hex modulus, matching node-forge `BigInteger(n,16).bitLength()`
 * (firmware `hp.maxChunkSize` uses this). RSA moduli carry the top bit set, so
 * this is normally just `nHex.length * 4`; leading zeros are stripped to be safe.
 */
function modulusBitLength(nHex: string): number {
  const significant = nHex.replace(/^0+/, "");
  if (significant.length === 0) return 0;
  const padded = significant.length % 2 === 0 ? significant : `0${significant}`;
  const bytes = Buffer.from(padded, "hex");
  return (bytes.length - 1) * 8 + bytes[0]!.toString(2).length;
}

/**
 * Transport-signature encryptor for TP-Link. The firmware dispatches on
 * `Br.isSupport("13_rsa_pad_with_pkcs1_oaep")` (FEATURE_MAP → [SG_L1_S2]):
 *
 *  - **oaep** (SG-certified units, incl. the operator's Archer AX12 whose
 *    certification is `['EU CE','Egypt NTRA','EU CE RED','SG CLS L1 STAGE2']`):
 *    node-forge `hp` — RSA PKCS#1 OAEP/SHA-1, inner-chunked at
 *    `bitLength/8 − 42`. This is what the live device accepts; v1.5 here is
 *    exactly what produced the live HTTP 403 (server-side signature failure).
 *  - **pkcs1** (units without SG certification): the firmware's static
 *    `cr.encrypt` — jsencrypt v1.5, ONE block per 53-char slice (53 = 64−11 is
 *    the exact v1.5 limit at the smallest 512-bit modulus), zero-padded to the
 *    modulus length. Ported from the bundle; NOT live-verified (no non-SG unit
 *    available), so it only ever runs when the device's own certification says
 *    so.
 *
 * Chunking mirrors firmware class `hp` for the OAEP branch:
 *  - outer: the caller slices signInput into SIGNATURE_CHUNK=53-char pieces;
 *  - inner (`hp.encrypt`): each piece's UTF-8 bytes are OAEP-encrypted as one
 *    block when ≤ maxChunkSize, otherwise split at maxChunkSize
 *    (`bitLength/8 − 42`). For the 512-bit auth key maxChunkSize = 22, so a
 *    53-char piece becomes 22+22+9 — three OAEP blocks.
 *
 * Each RSA block emits exactly k bytes → 2k lowercase hex, concatenated. The
 * server decrypts each k-byte block and concatenates, reconstructing the
 * signInput regardless of the chunk boundaries.
 */
export type RsaPadding = "oaep" | "pkcs1";

export class RsaChunkSigner {
  constructor(
    readonly nHex: string,
    readonly eHex: string,
    readonly padding: RsaPadding = "oaep",
    /**
     * Test seam: replaces the raw single-block encryption primitive. The
     * default dispatches on `padding` (node `publicEncrypt`); tests inject a
     * recorder so they can assert the exact signInput/chunking without private
     * decryption (which Bun refuses).
     */
    private readonly rsaEncrypt: (key: KeyObject, chunk: Buffer) => Buffer =
      padding === "oaep"
        ? (key, chunk) =>
            publicEncrypt(
              { key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" } as unknown as Parameters<typeof publicEncrypt>[0],
              chunk,
            )
        : (key, chunk) =>
            publicEncrypt(
              { key, padding: constants.RSA_PKCS1_PADDING } as unknown as Parameters<typeof publicEncrypt>[0],
              chunk,
            ),
  ) {}

  /** Firmware `hp.maxChunkSize`: modulus bytes minus the OAEP-SHA1 overhead. */
  get maxChunkSize(): number {
    return Math.floor(modulusBitLength(this.nHex) / 8) - OAEP_SHA1_OVERHEAD;
  }

  /**
   * Encrypts the signInput: outer 53-char slices (firmware
   * `_getEncryptedSignature`), then per padding — OAEP inner-chunks each slice
   * at `maxChunkSize` (firmware `hp.encrypt`); v1.5 encrypts each slice as a
   * single block padded to the modulus length (firmware static `cr.encrypt`).
   * Returns concatenated lowercase hex.
   */
  signChunks(message: string): string {
    const key = rsaPublicKey(this.nHex, this.eHex);
    let out = "";
    if (this.padding === "pkcs1") {
      for (let i = 0; i < message.length; i += SIGNATURE_CHUNK) {
        const block = this.rsaEncrypt(key, Buffer.from(message.slice(i, i + SIGNATURE_CHUNK), "utf8"));
        out += block.toString("hex").padStart(this.nHex.length, "0");
      }
      return out;
    }
    const maxChunk = this.maxChunkSize;
    for (let i = 0; i < message.length; i += SIGNATURE_CHUNK) {
      const slice = Buffer.from(message.slice(i, i + SIGNATURE_CHUNK), "utf8");
      // hp.encrypt: one block if the slice fits maxChunkSize, else chunk at it.
      for (let j = 0; j < slice.length; j += maxChunk) {
        out += this.rsaEncrypt(key, slice.subarray(j, j + maxChunk)).toString("hex");
      }
    }
    return out;
  }
}

/**
 * Single-block RSA PKCS#1 v1.5 encryption of the login password, matching the
 * firmware's *static* `cr.encrypt(t, n, e)` (jsencrypt `Eu`): one v1.5 block,
 * hex, left-padded to the modulus length. This is the `password` field value
 * the firmware builds via `de(password, encryptKey)` — `encryptKey` being the
 * `[n, e]` pair served by `login?form=keys` (NOT the `form=auth` transport
 * key). The administrator password is capped at 32 chars by the UI, so a
 * single block always fits (v1.5 max plaintext = k−11 ≥ 53 even at 512 bits).
 *
 * Unlike the transport signature, this path never consults the OAEP feature
 * flag — the firmware's static encryptor is unconditionally v1.5.
 */
export function rsaEncryptPassword(plaintext: string, nHex: string, eHex: string): string {
  const key = rsaPublicKey(nHex, eHex);
  const block = publicEncrypt(
    { key, padding: constants.RSA_PKCS1_PADDING } as unknown as Parameters<typeof publicEncrypt>[0],
    Buffer.from(plaintext, "utf8"),
  );
  return block.toString("hex").padStart(nHex.length, "0");
}
