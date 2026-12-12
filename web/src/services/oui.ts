/**
 * MAC OUI vendor lookup — TypeScript fallback.
 *
 * The authoritative OUI database lives in the Rust core (the full IEEE MA-L
 * registry, vendored at crates/portwatch-core/data/ieee-oui.csv); the engine
 * resolves vendors server-side and ships them with every scan. This small,
 * high-confidence subset only covers devices whose MAC arrived without an
 * engine-resolved vendor (older engine, CLI-sourced observations, router
 * client listings) — better to leave a device "unknown" than to invent a
 * vendor from a guess. The UI labels the column as a heuristic either way.
 *
 * Keep entries in sync with the registry only by hand; run
 * `bun scripts/refresh-oui.ts` for the Rust side.
 */

const OUI_TABLE: Record<string, string> = {
  // Apple Inc.
  "00:03:E4": "Apple",
  "00:05:02": "Apple",
  "00:16:CB": "Apple",
  "00:1C:B3": "Apple",
  "00:1D:4F": "Apple",
  "00:1E:C2": "Apple",
  "00:22:FD": "Apple",
  "00:25:BC": "Apple",
  // Raspberry Pi Foundation (also common on SBC-flavoured IoT gear)
  "B8:27:EB": "Raspberry Pi",
  "DC:A6:32": "Raspberry Pi",
  "E4:5F:01": "Raspberry Pi",
  // Cisco Systems
  "00:00:0C": "Cisco",
  // Espressif (ESP32/ESP8266 — strong IoT signal)
  "24:0A:C0": "Espressif",
  // Realtek Semiconductor
  "00:E0:4C": "Realtek",
};

const MAC_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

/** Returns the vendor for a MAC's first three octets, or null when unknown. */
export function lookupVendor(mac: string | null | undefined): string | null {
  if (!mac) return null;
  const normalized = mac.toUpperCase();
  if (!MAC_RE.test(normalized)) return null;
  return OUI_TABLE[normalized.slice(0, 8)] ?? null;
}

/** Exposed for tests and for swapping in a full registry later. */
export function ouiTableSize(): number {
  return Object.keys(OUI_TABLE).length;
}

/**
 * True when the MAC carries the IEEE locally-administered bit (first octet,
 * 0x02) — the hallmark of randomized/private MACs, also set on VM interfaces
 * and some enterprise hardware. A strong identity signal, never proof.
 *
 * Mirrors `portwatch_core::oui::is_locally_administered`; the engine ships
 * the same fact as `mac_local` on its scan responses, and the dashboard
 * recomputes it here so CLI-sourced and router-sourced observations get the
 * same honest label without an engine round trip. Invalid MACs return false
 * (no claim either way).
 */
export function isLocallyAdministered(mac: string | null | undefined): boolean {
  if (!mac) return false;
  const normalized = mac.trim().toUpperCase();
  if (!MAC_RE.test(normalized)) return false;
  const firstOctet = Number.parseInt(normalized.slice(0, 2), 16);
  return (firstOctet & 0x02) !== 0;
}