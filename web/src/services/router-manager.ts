import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { RouterCapabilities, RouterClientInfo, RouterConfig, RouterConfigView, RouterDiagnosticsReport, RouterStatus, TrafficSample } from "../shared/types";
import { createRouterProvider } from "../router-integrations/registry";
import type { AccessStateSnapshot, ControlTarget, RouterProvider } from "../router-integrations/types";
import { RouterError } from "../router-integrations/types";

interface StoredConfig extends Omit<RouterConfig, "password"> {
    password?: string;
}

/** Config view safe to expose to the frontend: never includes the password. */
export type SafeRouterConfig = RouterConfigView;

function toSafe(config: StoredConfig): SafeRouterConfig {
    return {
        provider: config.provider,
        baseUrl: config.baseUrl,
        username: config.username,
        enableFirewallControl: config.enableFirewallControl ?? false,
        hasPassword: Boolean(config.password),
    };
}

/**
 * Owns the active router provider: loads persisted configuration (chmod 600),
 * performs capability detection on connect and exposes gated operations. If
 * a router is not configured or lacks a capability, every method throws an
 * explicit `unsupported_operation` — nothing is ever simulated.
 */
export class RouterManager {
    private provider: RouterProvider | null = null;
    private config: StoredConfig | null = null;
    private capabilities: RouterCapabilities | null = null;
    private lastError: string | null = null;
    private lastCheckedAt: string | null = null;
    /**
     * Most recent diagnostics run from THIS server session (in-memory only,
     * never persisted). The staged write workflow (commit AD) reads it as an
     * objective precondition: no authenticated, error-free run this session
     * means no writes. Any configuration change clears it — evidence from a
     * previous provider or configuration must not authorize writes to a new
     * one.
     */
    private lastDiagnostics: RouterDiagnosticsReport | null = null;

    constructor(
        private readonly storePath: string,
        private readonly onStatusChange?: (status: RouterStatus) => void,
    ) {
        this.load();
    }

    // ------------------------------------------------------------------ config

    private load(): void {
        if (!existsSync(this.storePath)) return;
        try {
            const stored = JSON.parse(readFileSync(this.storePath, "utf8")) as StoredConfig;
            const envPassword = process.env["PORTWATCH_ROUTER_PASSWORD"];
            if (envPassword) stored.password = envPassword;
            this.provider = createRouterProvider(stored);
            this.config = stored;
        } catch {
            console.warn(`[router] could not parse ${this.storePath}; starting unconfigured`);
            this.provider = null;
            this.config = null;
        }
    }

    get configured(): boolean {
        return this.config !== null && this.provider !== null;
    }

    /** Persisted configuration as a frontend-safe view (no credentials). */
    safeConfig(): SafeRouterConfig | null {
        return this.config ? toSafe(this.config) : null;
    }

    /** Saves configuration atomically-ish: writes, then chmods to 0600. */
    saveConfig(input: RouterConfig): void {
        mkdirSync(dirname(this.storePath), { recursive: true });
        const previous = this.config?.password;
        const stored: StoredConfig = { ...input, password: input.password || previous };
        writeFileSync(this.storePath, JSON.stringify(stored, null, 2) + "\n", "utf8");
        try {
            chmodSync(this.storePath, 0o600); // credentials on disk must not be world-readable
        } catch {
            // Non-fatal (e.g. odd filesystem); config still usable in-memory.
        }
        this.config = stored;
        this.provider = createRouterProvider(stored);
        this.capabilities = null; // new provider → re-detect on next connect
        this.lastDiagnostics = null; // new configuration → verification evidence must be re-established
        this.emitStatus();
    }

    /** Drops configuration (router stays unconfigured) and removes it from disk. */
    clearConfig(): void {
        try {
            unlinkSync(this.storePath);
        } catch {
            // File already absent (or odd filesystem); in-memory state is cleared either way.
        }
        this.config = null;
        this.provider = null;
        this.capabilities = null;
        this.lastError = null;
        this.lastDiagnostics = null;
        this.emitStatus();
    }

    // ------------------------------------------------------------------ status

    status(): RouterStatus {
        return {
            configured: this.configured,
            providerId: this.config?.provider ?? null,
            connected: Boolean(this.provider && this.capabilities),
            reachable: Boolean(this.capabilities),
            capabilities: this.capabilities,
            message: this.lastError,
            lastCheckedAt: this.lastCheckedAt,
            config: this.config ? toSafe(this.config) : null,
        };
    }

    private emitStatus(): void {
        this.onStatusChange?.(this.status());
    }

    // ------------------------------------------------------------------ connect

    /** Authenticates + detects capabilities. Throws RouterError on failure. */
    async connect(): Promise<RouterCapabilities> {
        if (!this.provider) {
            throw Object.assign(new Error("no router configured"), { name: "NoRouter" });
        }
        this.lastCheckedAt = new Date().toISOString();
        try {
            await this.provider.login();
            this.capabilities = await this.provider.capabilities();
            this.lastError = null;
            this.emitStatus();
            return this.capabilities;
        } catch (error) {
            this.lastError = error instanceof Error ? error.message : String(error);
            this.emitStatus();
            throw error;
        }
    }

    /** Login + capabilities in one call, as a status report (never throws). */
    async testConnection(): Promise<{ ok: boolean; status: RouterStatus }> {
        try {
            await this.connect();
            return { ok: true, status: this.status() };
        } catch (error) {
            return {
                ok: false,
                status: { ...this.status(), connected: false, reachable: false, message: (error as Error).message },
            };
        }
    }

    // ------------------------------------------------------------------ gated operations

    private requireProvider(): RouterProvider {
        if (!this.provider) throw new RouterError("unsupported_operation", "no router configured");
        return this.provider;
    }

    private async requireCapability(key: keyof RouterCapabilities): Promise<RouterProvider> {
        const provider = this.requireProvider();
        if (!this.capabilities) await this.connect(); // lazy auth + detection
        if (!this.capabilities?.[key]) {
            throw new RouterError(
                "unsupported_operation",
                `operation unsupported on the connected router (capability '${key}' not detected)`,
            );
        }
        return provider;
    }

    async getClients(): Promise<RouterClientInfo[]> {
        await this.requireCapability("clients");
        return this.provider!.getClients();
    }

    async getTraffic(client?: ControlTarget | null): Promise<TrafficSample | null> {
        await this.requireCapability("trafficStats");
        return this.provider!.getTraffic(client ?? null);
    }

    async blockInternet(target: ControlTarget): Promise<void> {
        const provider = await this.requireCapability("internetControl");
        await provider.blockInternet(target);
    }

    async unblockInternet(target: ControlTarget): Promise<void> {
        const provider = await this.requireCapability("internetControl");
        await provider.unblockInternet(target);
    }

    /**
     * Ordered verification report for providers that implement `diagnostics`
     * (TP-Link: handshake prerequisites + authenticated read probes). Never
     * mutates the stored configuration; a supplied password is used in-memory
     * by the provider for this run only.
     */
    async diagnostics(options?: { password?: string }): Promise<RouterDiagnosticsReport> {
        const provider = this.requireProvider();
        if (!provider.diagnostics) {
            throw new RouterError("unsupported_operation", "the configured router provider does not offer a diagnostics report");
        }
        const report = await provider.diagnostics(options);
        this.lastDiagnostics = report; // retained for the write gate (commit AD)
        return report;
    }

    /**
     * The most recent diagnostics run from this server session, or null when
     * none ran (or the configuration changed since). The write gate reads it;
     * it is never persisted, so a restart simply requires a fresh run.
     */
    lastDiagnosticsReport(): RouterDiagnosticsReport | null {
        return this.lastDiagnostics;
    }

    /**
     * Read-back of the current access-control state, for verifying writes
     * after the fact (commit AD). Throws `unsupported_operation` when no
     * router is configured or the provider exposes no read-back — callers
     * must report that honestly rather than claim verification.
     */
    async readAccessState(): Promise<AccessStateSnapshot> {
        const provider = this.requireProvider();
        if (!provider.readAccessState) {
            throw new RouterError(
                "unsupported_operation",
                "the configured router provider does not expose an access-state read-back — verification stays honestly unavailable",
            );
        }
        return provider.readAccessState();
    }
}