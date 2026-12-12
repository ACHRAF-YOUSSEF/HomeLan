import type { DnsConfig } from "../shared/types";
import { AdGuardHomeProvider } from "./adguard";
import type { DnsProvider } from "./types";

export interface DnsProviderDescriptor {
  id: string;
  label: string;
  description: string;
}

/**
 * The DNS provider catalogue. Adding a DNS platform means adding an entry
 * here, implementing `DnsProvider` in a sibling file and wiring it in
 * {@link createDnsProvider} — nothing else in the system changes.
 */
export const SUPPORTED_DNS_PROVIDERS: DnsProviderDescriptor[] = [
  {
    id: "adguard",
    label: "AdGuard Home",
    description:
      "The stable /control/* management API of adguardhome, verified live against v1.0.2: query log, persistent clients, blocklists, user rules, rewrites, and the access list. The V2 draft API is not served by stable releases.",
  },
];

export function createDnsProvider(config: DnsConfig | null): DnsProvider | null {
  if (!config) return null;
  switch (config.provider) {
    case "adguard":
      return new AdGuardHomeProvider({
        baseUrl: config.baseUrl,
        username: config.username,
        password: config.password,
        // The same opt-in flag guards every write-side DNS operation.
        enableWriteControl: config.enableWriteControl,
      });
    default: {
      // Exhaustive switch keeps this honest if a provider id is added.
      const unknown: never = config.provider;
      throw new Error(`Unknown DNS provider: ${String(unknown)}`);
    }
  }
}