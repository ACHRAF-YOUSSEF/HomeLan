import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type {
  DnsAccessList,
  DnsCapabilities,
  DnsCheckResult,
  DnsClientInfo,
  DnsConfig,
  DnsConfigView,
  DnsFilteringStatus,
  DnsQueryEntry,
  DnsRewriteList,
  DnsServerStatus,
  DnsStatus,
} from "../shared/types";
import { createDnsProvider } from "../dns-integrations/registry";
import type { DnsProvider, DnsQueryLogOptions } from "../dns-integrations/types";
import { DnsError } from "../dns-integrations/types";

interface StoredDnsConfig extends Omit<DnsConfig, "password"> {
    password?: string;
}

/** Config view safe to expose to the frontend: never includes the password. */
export type SafeDnsConfig = DnsConfigView;

function toSafe(config: StoredDnsConfig): SafeDnsConfig {
    return {
        provider: config.provider,
        baseUrl: config.baseUrl,
        username: config.username,
        enableWriteControl: config.enableWriteControl ?? false,
        hasPassword: Boolean(config.password),
    };
}

/**
 * Owns the active DNS provider: loads persisted configuration (chmod 600),
 * performs capability detection on connect and exposes gated operations. If
 * a DNS instance is not configured or lacks a capability, every method throws
 * an explicit `unsupported_operation` — nothing is ever simulated. The
 * write-side opt-in lives on the stored configuration and is enforced by the
 * provider itself.
 */
export class DnsManager {
    private provider: DnsProvider | null = null;
    private config: StoredDnsConfig | null = null;
    private capabilities: DnsCapabilities | null = null;
    private server: DnsServerStatus | null = null;
    private lastError: string | null = null;
    private lastCheckedAt: string | null = null;

    constructor(
        private readonly storePath: string,
        private readonly onStatusChange?: (status: DnsStatus) => void,
    ) {
        this.load();
    }

    // ------------------------------------------------------------------ config

    private load(): void {
        if (!existsSync(this.storePath)) return;
        try {
            const stored = JSON.parse(readFileSync(this.storePath, "utf8")) as StoredDnsConfig;
            const envPassword = process.env["HOMELAN_DNS_PASSWORD"];
            if (envPassword) stored.password = envPassword;
            this.provider = createDnsProvider(stored);
            this.config = stored;
        } catch {
            console.warn(`[dns] could not parse ${this.storePath}; starting unconfigured`);
            this.provider = null;
            this.config = null;
        }
    }

    get configured(): boolean {
        return this.config !== null && this.provider !== null;
    }

    /** Persisted configuration as a frontend-safe view (no credentials). */
    safeConfig(): SafeDnsConfig | null {
        return this.config ? toSafe(this.config) : null;
    }

    /** Saves configuration atomically-ish: writes, then chmods to 0600. */
    saveConfig(input: DnsConfig): void {
        mkdirSync(dirname(this.storePath), { recursive: true });
        const previous = this.config?.password;
        const stored: StoredDnsConfig = { ...input, password: input.password || previous };
        writeFileSync(this.storePath, JSON.stringify(stored, null, 2) + "\n", "utf8");
        try {
            chmodSync(this.storePath, 0o600); // credentials on disk must not be world-readable
        } catch {
            // Non-fatal (e.g. odd filesystem); config still usable in-memory.
        }
        this.config = stored;
        this.provider = createDnsProvider(stored);
        this.capabilities = null; // new provider → re-detect on next connect
        this.server = null;
        this.emitStatus();
    }

    /** Drops configuration (DNS stays unconfigured) and removes it from disk. */
    clearConfig(): void {
        // Best-effort session teardown before the credentials go away.
        void this.provider?.logout();
        try {
            unlinkSync(this.storePath);
        } catch {
            // File already absent (or odd filesystem); in-memory state is cleared either way.
        }
        this.config = null;
        this.provider = null;
        this.capabilities = null;
        this.server = null;
        this.lastError = null;
        this.emitStatus();
    }

    // ------------------------------------------------------------------ status

    status(): DnsStatus {
        return {
            configured: this.configured,
            providerId: this.config?.provider ?? null,
            connected: Boolean(this.provider && this.capabilities),
            reachable: Boolean(this.capabilities),
            capabilities: this.capabilities,
            message: this.lastError,
            lastCheckedAt: this.lastCheckedAt,
            server: this.server,
            config: this.config ? toSafe(this.config) : null,
        };
    }

    private emitStatus(): void {
        this.onStatusChange?.(this.status());
    }

    // ------------------------------------------------------------------ connect

    /** Authenticates + detects capabilities + reads server status. */
    async connect(): Promise<DnsCapabilities> {
        if (!this.provider) {
            throw Object.assign(new Error("no DNS provider configured"), { name: "NoDns" });
        }
        this.lastCheckedAt = new Date().toISOString();
        try {
            await this.provider.login();
            this.capabilities = await this.provider.capabilities();
            this.server = await this.provider.serverStatus();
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
    async testConnection(): Promise<{ ok: boolean; status: DnsStatus }> {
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

    // ------------------------------------------------------------------ gated reads

    private requireProvider(): DnsProvider {
        if (!this.provider) throw new DnsError("unsupported_operation", "no DNS provider configured");
        return this.provider;
    }

    private async requireCapability(key: keyof DnsCapabilities): Promise<DnsProvider> {
        const provider = this.requireProvider();
        if (!this.capabilities) await this.connect(); // lazy auth + detection
        if (!this.capabilities?.[key]) {
            throw new DnsError(
                "unsupported_operation",
                `operation unsupported on the connected DNS instance (capability '${key}' not detected)`,
            );
        }
        return provider;
    }

    async getServerStatus(): Promise<DnsServerStatus> {
        await this.requireCapability("queryLog"); // any subsystem proves the session; status itself is cheap
        return this.provider!.serverStatus();
    }

    async getQueryLog(options: DnsQueryLogOptions): Promise<DnsQueryEntry[]> {
        await this.requireCapability("queryLog");
        return this.provider!.getQueryLog(options);
    }

    async getClients(): Promise<DnsClientInfo[]> {
        await this.requireCapability("clients");
        return this.provider!.getClients();
    }

    async getFilteringStatus(): Promise<DnsFilteringStatus> {
        await this.requireCapability("filtering");
        return this.provider!.getFilteringStatus();
    }

    async getRewrites(): Promise<DnsRewriteList> {
        await this.requireCapability("rewrites");
        return this.provider!.getRewrites();
    }

    async getAccessList(): Promise<DnsAccessList> {
        await this.requireCapability("accessList");
        return this.provider!.getAccessList();
    }

    async checkHost(host: string, client?: string | null): Promise<DnsCheckResult> {
        await this.requireCapability("filtering");
        return this.provider!.checkHost(host, client);
    }

    // ------------------------------------------------------------------ gated writes

    async addFilterList(url: string, name: string | null, whitelist: boolean): Promise<void> {
        const provider = await this.requireCapability("filtering");
        await provider.addFilterList(url, name, whitelist);
    }

    async setFilterList(url: string, data: { name: string | null; enabled: boolean }, whitelist: boolean): Promise<void> {
        const provider = await this.requireCapability("filtering");
        await provider.setFilterList(url, data, whitelist);
    }

    async removeFilterList(url: string, whitelist: boolean): Promise<void> {
        const provider = await this.requireCapability("filtering");
        await provider.removeFilterList(url, whitelist);
    }

    async refreshFilterLists(): Promise<number> {
        const provider = await this.requireCapability("filtering");
        return provider.refreshFilterLists();
    }

    async setUserRules(rules: string[]): Promise<void> {
        const provider = await this.requireCapability("filtering");
        await provider.setUserRules(rules);
    }

    async addClient(name: string, ids: string[]): Promise<void> {
        const provider = await this.requireCapability("clients");
        await provider.addClient(name, ids);
    }

    async updateClient(originalName: string, client: DnsClientInfo): Promise<void> {
        const provider = await this.requireCapability("clients");
        await provider.updateClient(originalName, client);
    }

    async removeClient(name: string): Promise<void> {
        const provider = await this.requireCapability("clients");
        await provider.removeClient(name);
    }

    async addRewrite(domain: string, answer: string, enabled: boolean): Promise<void> {
        const provider = await this.requireCapability("rewrites");
        await provider.addRewrite(domain, answer, enabled);
    }

    async deleteRewrite(domain: string, answer: string): Promise<void> {
        const provider = await this.requireCapability("rewrites");
        await provider.deleteRewrite(domain, answer);
    }

    async setAccessList(list: DnsAccessList): Promise<void> {
        const provider = await this.requireCapability("accessList");
        await provider.setAccessList(list);
    }
}