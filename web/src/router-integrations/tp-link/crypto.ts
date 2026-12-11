import type { KeyObject } from "node:crypto";
import { constants, createCipheriv, createDecipheriv, createHash, createPublicKey, publicEncrypt, randomInt } from "node:crypto";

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
/** Signature plaintext is chunked this way before RSA (firmware SIGNATURE_OFFSET). */
export const SIGNATURE_CHUNK = 53;

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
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
// RSA (firmware classes `hp`/`fi`: OAEP per-chunk encryption of hex input)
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
 * Signatures for TP-Link are RSA-OAEP over short plaintext slices. The exact
 * OAEP hash is not observable from the bundle (the router's bundled crypto
 * library defaults it), so it is a parameter with `sha1` as the firmware-typical
 * default; the diagnostics report flags this as needs-testing until verified on
 * real hardware. Output is lowercase hex per slice, concatenated — matching the
 * firmware `hp.encrypt` (each slice ≤ maxChunkSize, so one RSA op each).
 */
export class RsaChunkSigner {
  constructor(
    readonly nHex: string,
    readonly eHex: string,
    private readonly oaepHash: "sha1" | "sha256" = "sha1",
  ) {}

  /** Encrypts each `SIGNATURE_CHUNK`-char slice; returns concatenated hex. */
  signChunks(message: string): string {
    const key = rsaPublicKey(this.nHex, this.eHex);
    let out = "";
    // Bun's bundled node typings model the OAEP options union loosely, and
    // some builds reject the string spelling of the padding constant — use
    // the numeric constant directly (identical value at runtime).
    const options = { key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: this.oaepHash } as unknown as Parameters<typeof publicEncrypt>[0];
    for (let i = 0; i < message.length; i += SIGNATURE_CHUNK) {
      const slice = message.slice(i, i + SIGNATURE_CHUNK);
      out += publicEncrypt(options, Buffer.from(slice, "utf8")).toString("hex");
    }
    return out;
  }
}
