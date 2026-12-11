/**
 * MAC OUI vendor lookup.
 *
 * Intentionally a small, high-confidence subset of the IEEE registration —
 * better to leave a device "unknown" than to invent a vendor from a guess.
 * The UI labels this column as a heuristic, and for production coverage the
 * table below can be replaced with a full CSV download from the IEEE OUI
 * registry (same lookup shape, no code changes required).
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