import type { RouterConfig } from "../shared/types";
import { OpenWrtRouterProvider } from "./openwrt";
import { TpLinkArcherProvider } from "./tplink-archer";
import type { RouterProvider } from "./types";

export interface ProviderDescriptor {
  id: string;
  label: string;
  description: string;
}

/**
 * The provider catalogue. Adding a manufacturer means adding an entry here,
 * implementing `RouterProvider` in a sibling file and wiring it in
 * {@link createRouterProvider} — nothing else in the system changes.
 */
export const SUPPORTED_PROVIDERS: ProviderDescriptor[] = [
  {
    id: "openwrt",
    label: "OpenWrt",
    description:
      "uhttpd JSON-RPC (/ubus) as documented on openwrt.org. Client data requires luci-rpc; internet-access control requires explicit firewall-rule opt-in.",
  },
  {
    id: "tplink",
    label: "TP-Link Archer (AX1500 family)",
    description:
      "Reverse-engineered management interface of the router's own web UI (AES+RSA encrypted LUCI-style API), validated live against firmware AX12v1_1.10.2. Read-only client discovery first; blacklist block/unblock requires an explicit write opt-in and verified read access.",
  },
];

export function createRouterProvider(config: RouterConfig | null): RouterProvider | null {
  if (!config) return null;
  switch (config.provider) {
    case "openwrt":
      return new OpenWrtRouterProvider(
        { baseUrl: config.baseUrl, username: config.username, password: config.password },
        { enableFirewallControl: config.enableFirewallControl },
      );
    case "tplink":
      return new TpLinkArcherProvider({
        baseUrl: config.baseUrl,
        username: config.username,
        password: config.password,
        // The same opt-in flag guards all write-side router control.
        enableAccessControl: config.enableFirewallControl,
      });
    default: {
      // Exhaustive switch keeps this honest if a provider id is added.
      const unknown: never = config.provider;
      throw new Error(`Unknown router provider: ${String(unknown)}`);
    }
  }
}