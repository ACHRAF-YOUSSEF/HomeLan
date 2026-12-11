import type { LoginResponse } from "../shared/types";

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 h, plenty for a local admin session
const LOGIN_WINDOW_MS = 60_000;
const MAX_LOGIN_FAILURES_PER_WINDOW = 5;

/** Constant-time byte comparison to avoid leaking password shape via timing. */
function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256(text: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return new Uint8Array(digest);
}

interface LoginAttemptWindow {
  failures: number;
  windowStartMs: number;
}

/**
 * In-memory bearer-token auth for administrative operations.
 *
 * Tokens are random 32-byte hex strings stored server-side only; the client
 * keeps one in localStorage and sends it as `Authorization: Bearer <token>`.
 * Because tokens live in a header (not a cookie), this API is not vulnerable
 * to cross-site request forgery by default.
 */
export class AuthService {
  private readonly sessions = new Map<string, number>(); // token -> expiresAtMs
  private readonly loginWindows = new Map<string, LoginAttemptWindow>();
  private readonly expectedHash: Promise<Uint8Array>;

  constructor(private readonly password: string) {
    this.expectedHash = sha256(password);
  }

  /** Attempts a login; returns a session token or null when credentials fail. */
  async login(clientKey: string, password: string): Promise<LoginResponse | null> {
    const now = Date.now();

    // Simple per-client rate limit against brute force over localhost LAN.
    const window = this.loginWindows.get(clientKey);
    if (window && now - window.windowStartMs < LOGIN_WINDOW_MS) {
      if (window.failures >= MAX_LOGIN_FAILURES_PER_WINDOW) return null;
    } else {
      this.loginWindows.set(clientKey, { failures: 0, windowStartMs: now });
    }

    const supplied = await sha256(password);
    const expected = await this.expectedHash;
    if (!timingSafeEqual(supplied, expected)) {
      const w = this.loginWindows.get(clientKey)!;
      w.failures++;
      return null;
    }

    this.loginWindows.delete(clientKey);

    const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    const expiresAtMs = now + SESSION_TTL_MS;
    this.sessions.set(token, expiresAtMs);
    this.pruneExpired(now);

    return { token, expiresAtMs };
  }

  validate(token: string | undefined | null): boolean {
    if (!token) return false;
    const expiresAt = this.sessions.get(token);
    if (expiresAt === undefined) return false;
    if (Date.now() > expiresAt) {
      this.sessions.delete(token);
      return false;
    }
    return true;
  }

  revoke(token: string): void {
    this.sessions.delete(token);
  }

  private pruneExpired(now: number): void {
    for (const [token, expiresAt] of this.sessions) {
      if (expiresAt <= now) this.sessions.delete(token);
    }
  }
}