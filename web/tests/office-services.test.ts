import { describe, expect, test } from "bun:test";
import { OFFICE_PORT_PRESET, officeHintsFor, officeRolesFor } from "../src/shared/office-services";

/**
 * Office preset + suggestion logic (Phase 6, commit AB). Pure functions:
 * the preset must fit the engine's scan cap, every preset port must carry
 * a hint, and role suggestions must aggregate honestly (evidence ports
 * listed, strongest evidence first, nothing invented).
 */

describe("office port preset", () => {
    test("fits the engine's 64-port scan cap and is unique, sorted, in range", () => {
        expect(OFFICE_PORT_PRESET.length).toBeGreaterThan(0);
        expect(OFFICE_PORT_PRESET.length).toBeLessThanOrEqual(64);
        expect(new Set(OFFICE_PORT_PRESET).size).toBe(OFFICE_PORT_PRESET.length);
        for (const port of OFFICE_PORT_PRESET) {
            expect(Number.isInteger(port)).toBe(true);
            expect(port).toBeGreaterThanOrEqual(1);
            expect(port).toBeLessThanOrEqual(65_535);
        }
    });

    test("covers the office services the phase promises", () => {
        // printers, SMB, RDP, VNC, SSH, databases — the audit §19 Phase 6 row.
        for (const port of [515, 631, 9100, 139, 445, 3389, 5900, 22, 3306, 5432, 1433, 27017, 6379]) {
            expect(OFFICE_PORT_PRESET).toContain(port);
        }
    });
});

describe("officeHintsFor", () => {
    test("every preset port carries a hint; unrelated ports are excluded", () => {
        const hints = officeHintsFor([...OFFICE_PORT_PRESET]);
        expect(hints).toHaveLength(OFFICE_PORT_PRESET.length);
        expect(hints.map((h) => h.port)).toEqual([...OFFICE_PORT_PRESET].sort((a, b) => a - b));
        for (const hint of hints) {
            expect(hint.service.length).toBeGreaterThan(0);
            expect(hint.suggestion.length).toBeGreaterThan(0);
        }
        expect(officeHintsFor([80, 443, 3307])).toEqual([]); // 3307 is not 3306
    });

    test("input order does not matter; duplicates collapse away", () => {
        expect(officeHintsFor([9100, 631, 631])).toEqual(officeHintsFor([631, 9100]));
    });
});

describe("officeRolesFor", () => {
    test("no open ports → no suggestions", () => {
        expect(officeRolesFor([])).toEqual([]);
        expect(officeRolesFor([80, 443])).toEqual([]);
    });

    test("a printer's ports aggregate into one printer suggestion with evidence", () => {
        const roles = officeRolesFor([631, 9100]);
        expect(roles).toHaveLength(1);
        expect(roles[0].suggestion).toBe("printer");
        expect(roles[0].evidencePorts).toEqual([631, 9100]);
    });

    test("stronger evidence comes first; every match is kept, none invented", () => {
        const roles = officeRolesFor([22, 445, 3306, 631, 9100]);
        expect(roles[0].suggestion).toBe("printer"); // 2 evidence ports
        expect(roles[0].evidencePorts).toEqual([631, 9100]);
        const suggestions = roles.map((r) => r.suggestion);
        expect(suggestions).toContain("file server / NAS");
        expect(suggestions).toContain("database / data store");
        expect(suggestions).toContain("SSH host");
        expect(roles).toHaveLength(4); // no remote-desktop claim without 3389/5900
    });
});