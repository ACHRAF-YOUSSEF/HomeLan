import { AesCbc, RsaChunkSigner, randomNumericDigits, sha256Hex, AES_IV_LEN, AES_KEY_LEN } from "./crypto";

/**
 * State-machine port of the firmware encryptor (minified classes `ka` → alias
 * `di`, singleton accessor `Qa`) from the Archer AX12 / AX1500 web UI bundle
 * `update-store-B5mxx_Bs.js`. Behaviour reproduced exactly:
 *
 * - init(hash, seq, nHex, eHex): generate a fresh random numeric AES key+iv
 *   (16 decimal digits each — firmware `Ks()`), store RSA params + sequence.
 * - encrypt(payload, withAesKey): AES-CBC/PKCS7 the payload into base64, then
 *   build `sign` by RSA-OAEP-encrypting 53-char slices of
 *     [`k=<key>&i=<iv>&` if withAesKey]`h=<hash>&s=<seq><ciphertextLen>`
 *   After login (token present) the hash is refreshed to SHA256(ciphertext)
 *   per request, matching firmware REPLACE_HASH logic.
 * - decrypt(base64): AES decryption of response envelopes.
 */
export class TpLinkEncryptor {
  private key = "";
  private iv = "";
  private nHex = "";
  private eHex = "";
  private hash = "";
  private sequence = 0;
  private hasToken = false;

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

  get isReady(): boolean {
    return this.nHex !== "" && this.sequence !== 0;
  }

  /** Firmware `ka.encrypt` → `{}` until a sequence is set, else `{sign, data}`. */
  encrypt(payload: string, withAesKey = false): { sign: string; data: string } | Record<string, never> {
    if (!this.isReady) return {};
    const aes = new AesCbc(this.key, this.iv);
    const data = aes.encrypt(payload);
    if (this.hasToken) this.hash = sha256Hex(data); // REPLACE_HASH branch
    const signInput = withAesKey ? `k=${this.key}&i=${this.iv}&h=${this.hash}&s=${this.sequence}${data.length}` : `h=${this.hash}&s=${this.sequence}${data.length}`;
    return { sign: new RsaChunkSigner(this.nHex, this.eHex).signChunks(signInput), data };
  }

  decrypt(base64: string): string {
    return new AesCbc(this.key, this.iv).decrypt(base64);
  }
}
