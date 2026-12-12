import { describe, expect, test } from "bun:test";
import { isLocallyAdministered, lookupVendor, ouiTableSize } from "../src/services/oui";

describe("isLocallyAdministered (IEEE locally-administered bit)", () => {
    test("detects the bit in the first octet for randomized/private-style MACs", () => {
        // x2/x6/xA/xE first octets all carry the 0x02 bit.
        expect(isLocallyAdministered("02:00:00:00:00:01")).toBe(true);
        expect(isLocallyAdministered("F2:AA:BB:CC:DD:EE")).toBe(true);
        expect(isLocallyAdministered("0A:11:22:33:44:55")).toBe(true);
        expect(isLocallyAdministered("1A:2B:3C:4D:5E:6F")).toBe(true);
    });

    test("universally-administered MACs report false", () => {
        expect(isLocallyAdministered("B8:27:EB:00:00:01")).toBe(false); // Raspberry Pi
        expect(isLocallyAdministered("00:16:CB:11:22:33")).toBe(false); // Apple
        expect(isLocallyAdministered("58:04:4F:AA:BB:CC")).toBe(false); // TP-Link
    });

    test("is case-insensitive and tolerates surrounding whitespace", () => {
        expect(isLocallyAdministered("f2:aa:bb:cc:dd:ee")).toBe(true);
        expect(isLocallyAdministered("  F2:AA:BB:CC:DD:EE  ")).toBe(true);
    });

    test("invalid or absent MACs make no claim (false)", () => {
        expect(isLocallyAdministered(null)).toBe(false);
        expect(isLocallyAdministered(undefined)).toBe(false);
        expect(isLocallyAdministered("")).toBe(false);
        expect(isLocallyAdministered("not-a-mac")).toBe(false);
        expect(isLocallyAdministered("F2-AA-BB-CC-DD-EE")).toBe(false);
    });
});

describe("lookupVendor (TypeScript fallback table)", () => {
    test("resolves known prefixes from the fallback table", () => {
        expect(lookupVendor("B8:27:EB:00:00:01")).toBe("Raspberry Pi");
        expect(lookupVendor("00:16:CB:11:22:33")).toBe("Apple");
    });

    test("is case-insensitive", () => {
        expect(lookupVendor("b8:27:eb:00:00:01")).toBe("Raspberry Pi");
    });

    test("unknown prefixes and invalid input return null — never a guess", () => {
        expect(lookupVendor("01:23:45:67:89:AB")).toBeNull();
        expect(lookupVendor(null)).toBeNull();
        expect(lookupVendor("garbage")).toBeNull();
    });

    test("the fallback table stays small and high-confidence", () => {
        // A guard against the table silently growing into a half-synced copy
        // of the full registry; the Rust core owns the real database.
        expect(ouiTableSize()).toBeLessThan(50);
    });
});