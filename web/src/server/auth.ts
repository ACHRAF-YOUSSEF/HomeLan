import type { AuditSink } from "../services/audit-log";
import type { SessionRepo, UserRepo } from "../db/repos";
import type { LoginResponse, UserRole } from "../shared/types";

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 h, plenty for a local admin session
const LOGIN_WINDOW_MS = 60_000;
const MAX_LOGIN_FAILURES_PER_WINDOW = 5;

/** A validated bearer token, joined with its owning user row. */
export interface AuthSession {
  userId: string;
  username: string;
  role: UserRole;
  expiresAtMs: number;
}

interface LoginAttemptWindow {
  failures: number;
  windowStartMs: number;
}

function asRole(value: string): UserRole | null {
  return value === "admin" || value === "operator" || value === "viewer" ? value : null;
}

/**
 * Token hashing. Session rows store only this SHA-256 digest, so a database
 * dump never hands an attacker a working session. Bun.CryptoHasher keeps it
 * synchronous, which lets validate() stay sync on the request path.
 */
export function tokenHash(token: string): string {
  return new Bun.CryptoHasher("sha256").update(token).digest("hex");
}

/**
 * Database-backed auth for administrative operations.
 *
 * - Passwords are argon2id hashes (Bun.password) in the users table; the
 *   initial admin is bootstrapped from PORTWATCH_ADMIN_PASSWORD exactly once,
 *   after which the database is authoritative and the env var is ignored.
 * - Sessions are persistent: the raw bearer token is never stored, only its
 *   SHA-256 hash, so tokens survive a restart and a DB dump stays useless.
 * - Because tokens live in a header (not a cookie), this API is not
 *   vulnerable to cross-site request forgery by default.
 */
export class AuthService {
  private readonly loginWindows = new Map<string, LoginAttemptWindow>();
  /**
   * Unknown usernames still pay one argon2id verification against this
   * precomputed hash, so response timing does not reveal which accounts exist.
   */
  private readonly timingEqualizer: Promise<string>;

  constructor(
    private readonly users: UserRepo,
    private readonly sessions: SessionRepo,
    private readonly audit: AuditSink,
  ) {
    this.timingEqualizer = Bun.password.hash("portwatch-timing-equalizer", { algorithm: "argon2id" });
  }

  /**
   * Creates the initial admin account when the users table is empty. The
   * supplied password only seeds first boot — it is hashed and stored, and
   * later calls are no-ops so a changed env var can never silently alter
   * an existing account.
   */
  async bootstrapAdmin(password: string, generated: boolean): Promise<boolean> {
    if (this.users.count() > 0) return false;
    const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
    const user = this.users.create("admin", hash, "admin");
    this.audit.append({
      actor: user.username,
      action: "admin_bootstrap",
      detail: `initial admin account created (${generated ? "generated password" : "password from environment"})`,
      result: "ok",
    });
    return true;
  }

  /** Attempts a login; returns a session token or null when credentials fail. */
  async login(clientKey: string, username: string, password: string): Promise<LoginResponse | null> {
    const now = Date.now();

    // Simple per-client rate limit against brute force over localhost LAN.
    // Insertion order follows the start of each fixed window.
    for (const [key, entry] of this.loginWindows) {
      if (now - entry.windowStartMs < LOGIN_WINDOW_MS) break;
      this.loginWindows.delete(key);
    }
    const window = this.loginWindows.get(clientKey) ?? { failures: 0, windowStartMs: now };
    if (window.failures >= MAX_LOGIN_FAILURES_PER_WINDOW) return null;
    // Reserve the attempt before awaiting Argon2 so parallel requests share the limit.
    this.loginWindows.set(clientKey, window);
    window.failures++;

    const user = this.users.findByUsername(username);
    let ok: boolean;
    if (user) {
        ok = await Bun.password.verify(password, user.password_hash);
    } else {
        // burn an equivalent argon2id verification before failing, so unknown
        // usernames are indistinguishable by timing from wrong passwords
        await Bun.password.verify(password, await this.timingEqualizer);
        ok = false;
    }
    if (!ok || !user) {
      return null;
    }

    const role = asRole(user.role);
    if (!role) return null; // the schema CHECK should make this unreachable; fail closed

    if (this.loginWindows.get(clientKey) === window) this.loginWindows.delete(clientKey);

    const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    const expiresAtMs = now + SESSION_TTL_MS;
    this.sessions.create(tokenHash(token), user.id, expiresAtMs);
    this.sessions.pruneExpired(now);

    this.audit.append({ actor: user.username, action: "login", detail: "session started", result: "ok" });

    return { token, expiresAtMs, username: user.username, role };
  }

  /** Validates a bearer token against persistent sessions; null when invalid or expired. */
  validate(token: string | undefined | null): AuthSession | null {
    if (!token) return null;
    const resolved = this.sessions.resolve(tokenHash(token));
    if (!resolved) return null;
    const role = asRole(resolved.role);
    if (!role) return null; // fail closed on an unexpected role value
    return {
      userId: resolved.userId,
      username: resolved.username,
      role,
      expiresAtMs: resolved.expiresAtMs,
    };
  }

  revoke(token: string): void {
    this.sessions.revoke(tokenHash(token));
  }
}
