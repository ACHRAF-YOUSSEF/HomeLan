import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/db/index";
import { runMigrations } from "../src/db/migrations";
import { AlertRepo, DeviceEventRepo, DeviceRepo, GroupRepo, IdentityRepo, ScanRepo, ensurePlaceholderDevice } from "../src/db/repos";
import { DeviceStore } from "../src/services/device-store";
import type { DeviceOverlay, ScannedDevice } from "../src/shared/types";

const T0 = "2026-01-01T00:00:00.000Z";
const T1 = "2026-01-01T00:05:00.000Z";
const T2 = "2026-01-01T00:10:00.000Z";

function dev(ip: string, hostname: string | null = null, mac: string | null = null): ScannedDevice {
    return { ip, hostname, mac };
}

/** A store backed by a fresh migrated in-memory SQLite database. */
function persistedStore() {
    const db = openDatabase(":memory:");
    runMigrations(db, join(import.meta.dir, "..", "src", "db", "migrations"));
    const make = () =>
        new DeviceStore(undefined, {
            devices: new DeviceRepo(db),
            scans: new ScanRepo(db),
            identities: new IdentityRepo(db),
            events: new DeviceEventRepo(db),
            alerts: new AlertRepo(db),
        });
    return { db, store: make(), make };
}

describe("DeviceStore.applyScan merge semantics", () => {
    test("a brand-new sweep registers the device and reports it as added + newly reachable", () => {
        const store = new DeviceStore();
        const report = store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5", "host-a", "aa:bb:cc:dd:ee:ff")]);

        expect(report.added).toHaveLength(1);
        expect(report.newlyReachable).toEqual(["10.0.0.5"]);
        expect(report.wentOffline).toHaveLength(0);

        const record = store.get("10.0.0.5");
        expect(record).toBeDefined();
        expect(record?.hostname).toBe("host-a");
        expect(record?.reachable).toBe(true);
        expect(record?.firstSeen).toBe(T0);
        expect(record?.lastScanSubnet).toBe("10.0.0.0/24");
    });

    test("absence from a later sweep of the SAME subnet marks offline but never deletes", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5"), dev("10.0.0.6")]);

        const report = store.applyScan("10.0.0.0/24", T1, [dev("10.0.0.6")]);

        expect(report.wentOffline).toEqual(["10.0.0.5"]);
        // Offline ≠ deleted: the registry still knows about it, with stale data intact.
        const record = store.get("10.0.0.5");
        expect(record).toBeDefined();
        expect(record?.reachable).toBe(false);
        expect(record?.lastSeen).toBe(T0);
    });

    test("a sweep of a DIFFERENT subnet leaves out-of-scope devices untouched", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]);

        const report = store.applyScan("192.168.9.0/24", T1, [dev("192.168.9.2")]);

        expect(report.wentOffline).toHaveLength(0);
        expect(store.get("10.0.0.5")?.reachable).toBe(true);
    });

    test("hostname changes are reported and stored", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5", "old-name")]);

        const report = store.applyScan("10.0.0.0/24", T1, [dev("10.0.0.5", "new-name")]);

        expect(report.changedFields).toContain("10.0.0.5:hostname");
        expect(store.get("10.0.0.5")?.hostname).toBe("new-name");
        expect(store.get("10.0.0.5")?.lastSeen).toBe(T1);
    });

    test("admin overlays are applied when a device is first seen", () => {
        const overlays = new Map<string, DeviceOverlay>([["10.0.0.7", { name: "Lab Laptop", trusted: true }]]);
        const store = new DeviceStore(overlays);

        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.7")]);

        const record = store.get("10.0.0.7");
        expect(record?.name).toBe("Lab Laptop");
        expect(record?.trusted).toBe(true);
    });
});

describe("DeviceStore OUI enrichment (commit I)", () => {
    test("an engine-supplied vendor wins over the TypeScript fallback table", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [
            // 00:16:CB is Apple in the fallback table; the engine overrides it.
            { ip: "10.0.0.5", hostname: null, mac: "00:16:CB:11:22:33", vendor: "Engine-resolved vendor" },
        ]);
        expect(store.get("10.0.0.5")?.vendor).toBe("Engine-resolved vendor");
    });

    test("without an engine vendor the fallback fills known prefixes; unknowns stay null", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [
            { ip: "10.0.0.5", mac: "B8:27:EB:AA:BB:CC" },
            { ip: "10.0.0.6", mac: "01:23:45:67:89:AB" }, // not in the fallback table
        ]);
        expect(store.get("10.0.0.5")?.vendor).toBe("Raspberry Pi");
        expect(store.get("10.0.0.6")?.vendor).toBeNull();
    });

    test("a MAC change refreshes both vendor (engine-preferred) and the LAA bit", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: "B8:27:EB:00:00:01" }]);
        expect(store.get("10.0.0.5")?.vendor).toBe("Raspberry Pi");
        expect(store.get("10.0.0.5")?.macLocal).toBe(false);

        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.5", mac: "F2:AA:BB:CC:DD:EE", vendor: "TP-Link Systems Inc." }]);
        const record = store.get("10.0.0.5");
        expect(record?.vendor).toBe("TP-Link Systems Inc."); // engine wins on change too
        expect(record?.macLocal).toBe(true);
    });

    test("macLocal reflects the IEEE bit: set on new sightings, undefined without a MAC", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [
            { ip: "10.0.0.5", mac: "02:11:22:33:44:55" }, // locally administered
            { ip: "10.0.0.6", mac: "00:11:22:33:44:55" }, // universally administered
            { ip: "10.0.0.7" }, // no MAC: the field makes no claim
        ]);
        expect(store.get("10.0.0.5")?.macLocal).toBe(true);
        expect(store.get("10.0.0.6")?.macLocal).toBe(false);
        expect(store.get("10.0.0.7")?.macLocal).toBeUndefined();
    });

    test("router enrichment computes the LAA bit for MACs it supplies", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]); // no MAC yet
        store.mergeRouterClients([{ ip: "10.0.0.5", mac: "de:ad:be:ef:00:01" }]); // LAA bit set
        expect(store.get("10.0.0.5")?.macLocal).toBe(true);
    });
});

describe("DeviceStore identity resolution (commit J)", () => {
    // Universally administered (LAA bit clear) vs randomized-style MACs.
    const UNIVERSAL = "B8:27:EB:00:11:22:33";
    const LOCALLY = "F2:AA:BB:CC:DD:EE";

    test("a known device observed at a new IP moves; UUID, overlay, and membership survive", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        store.setOverlay("10.0.0.5", { name: "Lab NAS" });
        const devices = new DeviceRepo(db);
        const id = devices.idForIp("10.0.0.5");
        expect(store.get("10.0.0.5")?.id).toBe(id);
        const groups = new GroupRepo(db);
        groups.createGroup("g1", "NAS");
        groups.addMember("g1", "10.0.0.5");

        const report = store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: UNIVERSAL }]);

        // The registry followed the device; nothing was duplicated.
        expect(store.get("10.0.0.5")).toBeUndefined();
        const moved = store.get("10.0.0.9");
        expect(moved?.mac).toBe(UNIVERSAL);
        expect(moved?.id).toBe(id);
        expect(moved?.name).toBe("Lab NAS"); // overlay survives the move
        expect(report.added).toHaveLength(0);
        expect(report.changedFields.some((c) => c.includes("10.0.0.5->10.0.0.9"))).toBe(true);

        // The same UUID, the same group membership — the point of UUID identity.
        expect(devices.idForIp("10.0.0.9")).toBe(id);
        expect(groups.listGroups()[0].memberIps).toEqual(["10.0.0.9"]);

        // The move is logged with evidence; both IPs remain queryable as history.
        const events = new DeviceEventRepo(db).listForDevice(id!);
        expect(events[0].kind).toBe("ip_changed");
        expect(events[0].evidence).toEqual({ from: "10.0.0.5", to: "10.0.0.9", mac: UNIVERSAL });
        const identities = new IdentityRepo(db).listForDevice(id!);
        const ips = identities.filter((i) => i.kind === "ip").map((i) => i.value);
        expect(ips).toContain("10.0.0.5"); // history of where the device lived
        expect(ips).toContain("10.0.0.9");
    });

    test("a locally-administered MAC never justifies a move — both rows stay, both flagged", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: LOCALLY }]);
        const report = store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: LOCALLY }]);

        expect(store.get("10.0.0.5")).toBeDefined(); // no move happened
        expect(store.get("10.0.0.9")).toBeDefined(); // separate row, not a merge
        expect(report.added).toHaveLength(1);
        expect(store.get("10.0.0.5")?.identityAmbiguous).toBe(true);
        expect(store.get("10.0.0.9")?.identityAmbiguous).toBe(true);
        expect(new DeviceRepo(db).get("10.0.0.5")?.identityAmbiguous).toBe(true); // mirrored to SQLite

        const id = new DeviceRepo(db).idForIp("10.0.0.5")!;
        const events = new DeviceEventRepo(db).listForDevice(id);
        expect(events[0].kind).toBe("ambiguity_detected");
        expect(events[0].evidence.reason).toBe("locally_administered_mac_collision");
        expect(events[0].evidence.peerIp).toBe("10.0.0.9");
    });

    test("the same MAC at two IPs in one sweep is a collision: flag both, merge nothing", () => {
        const { store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        store.applyScan("10.0.0.0/24", T1, [
            { ip: "10.0.0.5", mac: UNIVERSAL },
            { ip: "10.0.0.9", mac: UNIVERSAL },
        ]);
        expect(store.get("10.0.0.5")?.identityAmbiguous).toBe(true);
        expect(store.get("10.0.0.9")?.identityAmbiguous).toBe(true);
    });

    test("a MAC change on the same IP is mac_changed history, not ambiguity", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.5", mac: "00:16:CB:44:55:66" }]);

        const record = store.get("10.0.0.5");
        expect(record?.mac).toBe("00:16:CB:44:55:66");
        expect(record?.identityAmbiguous).toBeFalsy();
        const id = new DeviceRepo(db).idForIp("10.0.0.5")!;
        const events = new DeviceEventRepo(db).listForDevice(id);
        expect(events.some((e) => e.kind === "mac_changed" && e.evidence.from === UNIVERSAL)).toBe(true);
    });

    test("moves work in-memory too (no persistence): the registry follows the device", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: UNIVERSAL }]);
        expect(store.get("10.0.0.5")).toBeUndefined();
        expect(store.get("10.0.0.9")?.mac).toBe(UNIVERSAL);
    });

    test("identity observations carry their source; re-observation only refreshes last_seen", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL, hostname: "nas.local" }]);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.5", mac: UNIVERSAL, hostname: "nas.local" }]);

        const id = new DeviceRepo(db).idForIp("10.0.0.5")!;
        const identities = new IdentityRepo(db).listForDevice(id);
        const macRow = identities.find((i) => i.kind === "mac");
        expect(macRow?.firstSeenAt).toBe(T0);
        expect(macRow?.lastSeenAt).toBe(T1);
        expect(macRow?.observationSource).toBe("scan");
        expect(identities.some((i) => i.kind === "hostname" && i.value === "nas.local")).toBe(true);
    });

    test("router-sourced observations are recorded with the router source", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5" }]); // no MAC yet
        store.mergeRouterClients([{ ip: "10.0.0.5", mac: UNIVERSAL, name: "nas" }]);

        const id = new DeviceRepo(db).idForIp("10.0.0.5")!;
        const identities = new IdentityRepo(db).listForDevice(id);
        expect(identities.find((i) => i.kind === "mac")?.observationSource).toBe("router");
    });

    test("a router row whose MAC belongs elsewhere never duplicates the identity", () => {
        const { store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        const result = store.mergeRouterClients([{ ip: "10.0.0.9", mac: UNIVERSAL }]);
        expect(result.added).toBe(0); // weak evidence, known identity: skip
        expect(store.get("10.0.0.9")).toBeUndefined();
    });

    test("the ambiguity flag survives a restart (hydration reads it back)", () => {
        const { store, make } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: LOCALLY }]);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: LOCALLY }]);
        expect(make().get("10.0.0.5")?.identityAmbiguous).toBe(true);
    });
});

describe("DeviceStore overlay / control fields", () => {
    test("setOverlay reflects immediately and null-clears the display name", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]);

        store.setOverlay("10.0.0.5", { name: "Workstation", category: "computer" });
        expect(store.get("10.0.0.5")?.name).toBe("Workstation");
        expect(store.get("10.0.0.5")?.category).toBe("computer");

        store.setOverlay("10.0.0.5", { name: null });
        expect(store.get("10.0.0.5")?.name).toBeNull();

        store.setOverlay("10.0.0.5", { trusted: true });
        expect(store.get("10.0.0.5")?.trusted).toBe(true);
    });

    test("setOverlay for an unknown IP is a no-op, not an error", () => {
        const store = new DeviceStore();
        expect(() => store.setOverlay("9.9.9.9", { name: "ghost" })).not.toThrow();
        expect(store.get("9.9.9.9")).toBeUndefined();
    });

    test("internet access and open ports only apply to known devices", () => {
        const store = new DeviceStore();
        expect(store.setInternetAccess("10.0.0.5", "blocked")).toBe(false);
        expect(store.setOpenPorts("10.0.0.5", [22, 80])).toBe(false);

        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]);
        expect(store.setInternetAccess("10.0.0.5", "blocked", "blocked by admin")).toBe(true);
        expect(store.get("10.0.0.5")?.internetAccess).toBe("blocked");
        expect(store.get("10.0.0.5")?.blockReason).toBe("blocked by admin");
        expect(store.setOpenPorts("10.0.0.5", [22, 80])).toBe(true);
        expect(store.get("10.0.0.5")?.openPorts).toEqual([22, 80]);
    });

    test("list() sorts by IPv4 octet order, not lexicographically", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.9"), dev("10.0.0.12"), dev("10.0.0.2")]);
        expect(store.list().map((d) => d.ip)).toEqual(["10.0.0.2", "10.0.0.9", "10.0.0.12"]);
    });
});

describe("DeviceStore.mergeRouterClients (router-sourced enrichment)", () => {
    test("adds a device the scanner never saw, marked reachable via router evidence", () => {
        const store = new DeviceStore();
        const merged = store.mergeRouterClients([{ ip: "192.168.0.77", mac: "aa:bb:cc:11:22:33", name: "printer" }]);

        expect(merged.added).toBe(1);
        const record = store.get("192.168.0.77");
        expect(record?.reachable).toBe(true);
        expect(record?.hostname).toBe("printer");
        expect(record?.mac).toBe("AA:BB:CC:11:22:33");
        // Router data is not a sweep scope — never tie it to a subnet.
        expect(record?.lastScanSubnet).toBeNull();
    });

    test("enriches known devices without disturbing scan-derived reachability", () => {
        const store = new DeviceStore();
        store.applyScan("192.168.0.0/24", T0, [dev("192.168.0.5")]); // seen, no mac/hostname

        const merged = store.mergeRouterClients([{ ip: "192.168.0.5", mac: "de:ad:be:ef:00:01", name: "known-host" }]);
        expect(merged.enriched).toBe(1);

        const record = store.get("192.168.0.5");
        expect(record?.mac).toBe("DE:AD:BE:EF:00:01");
        expect(record?.hostname).toBe("known-host");
        expect(record?.lastSeen).toBe(T0); // scan evidence untouched

        // Absence from the router list is weak evidence: nothing goes offline.
        const again = store.mergeRouterClients([]);
        expect(again.added).toBe(0);
        expect(store.get("192.168.0.5")?.reachable).toBe(true);
    });

    test("skips rows with neither ip nor mac", () => {
        const store = new DeviceStore();
        const merged = store.mergeRouterClients([{ name: "ghost" }, { ip: null, mac: null }]);
        expect(merged.added).toBe(0);
        expect(store.list()).toHaveLength(0);
    });
});

describe("DeviceStore write-through persistence", () => {
    test("sweeps land in SQLite: devices, history rows, offline marking", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5", "host-a"), dev("10.0.0.6")]);

        const devices = new DeviceRepo(db);
        expect(devices.get("10.0.0.5")?.hostname).toBe("host-a");
        expect(devices.get("10.0.0.5")?.reachable).toBe(true);

        // A second sweep without .5 marks it offline in the database too.
        store.applyScan("10.0.0.0/24", T1, [dev("10.0.0.6")]);
        expect(devices.get("10.0.0.5")?.reachable).toBe(false);
        expect(devices.get("10.0.0.5")?.connectionStatus).toBe("offline");

        // Both sweeps are recorded as history, newest first, with evidence.
        const scans = new ScanRepo(db).list({ limit: 10 });
        expect(scans).toHaveLength(2);
        expect(scans[0].devices.map((d) => d.ip)).toEqual(["10.0.0.6"]);
        expect(scans[1].devices.map((d) => d.ip).sort()).toEqual(["10.0.0.5", "10.0.0.6"]);
    });

    test("admin/control writes are durable and survive re-hydration (restart)", () => {
        const { db, store, make } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]);
        store.setOverlay("10.0.0.5", { name: "Workstation", trusted: true });
        store.setInternetAccess("10.0.0.5", "blocked", "blocked by admin");
        store.setOpenPorts("10.0.0.5", [22]);

        const revived = make(); // a fresh store over the same database
        const record = revived.get("10.0.0.5");
        expect(record?.name).toBe("Workstation");
        expect(record?.trusted).toBe(true);
        expect(record?.internetAccess).toBe("blocked");
        expect(record?.blockReason).toBe("blocked by admin");
        expect(record?.openPorts).toEqual([22]);
        // Scan evidence hydrated too — the restart is invisible to users.
        expect(record?.reachable).toBe(true);
        expect(record?.lastSeen).toBe(T0);
    });

    test("scan merges never clobber admin fields written through earlier", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]);
        store.setOverlay("10.0.0.5", { name: "Workstation", category: "computer" });

        store.applyScan("10.0.0.0/24", T1, [dev("10.0.0.5", "renamed-by-dhcp")]);

        const record = store.get("10.0.0.5");
        expect(record?.hostname).toBe("renamed-by-dhcp"); // observation refreshed
        expect(record?.name).toBe("Workstation"); // operator input untouched
        expect(record?.category).toBe("computer");
    });

    test("router merges write through: new rows insert, enrichment fills gaps only", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]); // seen, no mac/hostname
        store.mergeRouterClients([
            { ip: "10.0.0.5", mac: "de:ad:be:ef:00:01", name: "known-host" },
            { ip: "10.0.0.99", mac: "aa:bb:cc:dd:ee:ff", name: "router-only" },
        ]);

        const devices = new DeviceRepo(db);
        const enriched = devices.get("10.0.0.5");
        expect(enriched?.mac).toBe("DE:AD:BE:EF:00:01");
        expect(enriched?.hostname).toBe("known-host");
        expect(enriched?.lastScanSubnet).toBe("10.0.0.0/24"); // enrichment never re-scopes it

        const added = devices.get("10.0.0.99");
        expect(added?.hostname).toBe("router-only");
        expect(added?.lastScanSubnet).toBeNull(); // router evidence is not sweep scope
    });

    test("vendor and the locally-administered bit survive a scan round trip through SQLite", () => {
        const { db, store, make } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [
            { ip: "10.0.0.5", mac: "F2:AA:BB:CC:DD:EE", vendor: "TP-Link Systems Inc." },
            { ip: "10.0.0.6", mac: "B8:27:EB:00:00:01" },
            { ip: "10.0.0.7" },
        ]);

        const devices = new DeviceRepo(db);
        const laa = devices.get("10.0.0.5");
        expect(laa?.vendor).toBe("TP-Link Systems Inc.");
        expect(laa?.macLocal).toBe(true);
        expect(devices.get("10.0.0.6")?.macLocal).toBe(false);
        expect(devices.get("10.0.0.7")?.macLocal).toBeUndefined(); // no MAC, no claim

        // Survives restart: rehydration reads the attribute back.
        const revived = make().get("10.0.0.5");
        expect(revived?.vendor).toBe("TP-Link Systems Inc.");
        expect(revived?.macLocal).toBe(true);
    });

    test("router enrichment writes mac_local alongside the MAC it supplies", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [dev("10.0.0.5")]); // no MAC yet
        store.mergeRouterClients([{ ip: "10.0.0.5", mac: "de:ad:be:ef:00:01" }]); // LAA bit set

        const record = new DeviceRepo(db).get("10.0.0.5");
        expect(record?.mac).toBe("DE:AD:BE:EF:00:01");
        expect(record?.macLocal).toBe(true);
    });
});

describe("DeviceStore unknown-device alerts (commit M)", () => {
    test("a discovered unknown device raises one alert, carried on the scan report", () => {
        const { db, store } = persistedStore();
        const report = store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", hostname: "mystery", mac: "B8:27:EB:00:11:22:33" }]);

        expect(report.alerts).toHaveLength(1);
        const alert = report.alerts[0];
        expect(alert.kind).toBe("unknown_device");
        expect(alert.status).toBe("open");
        expect(alert.deviceIp).toBe("10.0.0.5");
        expect(alert.message).toContain("10.0.0.5");
        expect(alert.message).toContain("mystery");
        expect(alert.message).toContain("B8:27:EB:00:11:22:33");

        // Durable too: the badge survives a restart.
        const alerts = new AlertRepo(db);
        expect(alerts.list()).toHaveLength(1);
        expect(alerts.list()[0].status).toBe("open");
    });

    test("re-discovery never re-raises — the report stays clean on later sweeps", () => {
        const { db, store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5" }]);

        const later = store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.5" }, { ip: "10.0.0.6" }]);
        expect(later.alerts).toHaveLength(1); // only the genuinely new device
        expect(later.alerts[0].deviceIp).toBe("10.0.0.6");

        const alerts = new AlertRepo(db);
        expect(alerts.list()).toHaveLength(2); // one per device, never per sighting
    });

    test("trusted or categorized devices never raise", () => {
        const { db, store } = persistedStore();
        // Overlay applied at first sighting: trusted from the start.
        const overlays = new Map<string, DeviceOverlay>([["10.0.0.7", { trusted: true }]]);
        const trustedStore = new DeviceStore(overlays, {
            devices: new DeviceRepo(db),
            scans: new ScanRepo(db),
            identities: new IdentityRepo(db),
            events: new DeviceEventRepo(db),
            alerts: new AlertRepo(db),
        });
        const report = trustedStore.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.7" }]);
        expect(report.alerts).toHaveLength(0);

        // A device categorized before the sweep also stays quiet.
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.8" }]);
        store.setOverlay("10.0.0.8", { category: "printer" });
        const later = store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.8" }]);
        expect(later.alerts).toHaveLength(0);
        expect(new AlertRepo(db).countOpen()).toBe(0); // the .8 alert was dismissed by the edit
    });

    test("setOverlay dismisses the open alert; a name-only edit does not", () => {
        const { db, store } = persistedStore();
        const alerts = new AlertRepo(db);
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5" }]);
        expect(alerts.countOpen()).toBe(1);

        store.setOverlay("10.0.0.5", { name: "Workstation" }); // cosmetic: alert stays open
        expect(alerts.countOpen()).toBe(1);

        store.setOverlay("10.0.0.5", { category: "computer" }); // classified: dismissed
        expect(alerts.countOpen()).toBe(0);
        expect(alerts.list()[0].status).toBe("dismissed");

        // And the dismissal is sticky: rediscovery never resurrects it.
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.5" }]);
        expect(alerts.countOpen()).toBe(0);
        expect(alerts.list()).toHaveLength(1);
    });

    test("trust alone also dismisses the open alert", () => {
        const { db, store } = persistedStore();
        const alerts = new AlertRepo(db);
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5" }]);
        store.setOverlay("10.0.0.5", { trusted: true });
        expect(alerts.countOpen()).toBe(0);
    });

    test("router-sourced additions never raise — the operator asked for that listing", () => {
        const { db, store } = persistedStore();
        const merged = store.mergeRouterClients([{ ip: "10.0.0.5", mac: "B8:27:EB:00:11:22:33", name: "printer" }]);
        expect(merged.added).toBe(1);
        expect(new AlertRepo(db).countOpen()).toBe(0);
    });

    test("regression: a runtime placeholder + a later sweep adopts the row instead of crashing", () => {
        // Group adds after boot write a never-scanned placeholder directly to
        // SQLite (ensurePlaceholderDevice), behind the store's back. A later
        // sweep discovering that IP used to hit devices.ip's UNIQUE constraint
        // — the adoption path updates the durable row instead.
        const { db, store } = persistedStore();
        const devices = new DeviceRepo(db);
        expect(ensurePlaceholderDevice(db, "10.0.0.77")).toBe(true);
        const placeholderId = devices.idForIp("10.0.0.77")!;

        const report = store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.77", hostname: "adopted-host", mac: "B8:27:EB:00:11:22:33" }]);

        // No crash, no duplicate: the placeholder's UUID survived the adoption.
        expect(devices.idForIp("10.0.0.77")).toBe(placeholderId);
        expect(report.added).toHaveLength(0); // adoption is not a "new device"
        expect(report.changedFields.some((c) => c.includes("placeholder_adopted"))).toBe(true);
        expect(report.newlyReachable).toContain("10.0.0.77");

        // The sweep's observations landed; the record is online now.
        const record = store.get("10.0.0.77");
        expect(record?.hostname).toBe("adopted-host");
        expect(record?.mac).toBe("B8:27:EB:00:11:22:33");
        expect(record?.reachable).toBe(true);
        expect(record?.connectionStatus).toBe("online");

        // Unknown + untrusted, so the alert still raises — once.
        const alerts = new AlertRepo(db);
        expect(report.alerts).toHaveLength(1);
        expect(alerts.countOpen()).toBe(1);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.77" }]);
        expect(alerts.list()).toHaveLength(1); // raise-once holds across adopt + rediscover
    });

    test("an alert follows the device across a DHCP move (keyed by UUID, not IP)", () => {
        const { db, store } = persistedStore();
        const alerts = new AlertRepo(db);
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: "B8:27:EB:00:11:22:33" }]);
        const deviceId = new DeviceRepo(db).idForIp("10.0.0.5")!;

        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: "B8:27:EB:00:11:22:33" }]); // moved

        const listed = alerts.list();
        expect(listed).toHaveLength(1); // no second alert for the "new" IP
        expect(listed[0].deviceId).toBe(deviceId);
        expect(listed[0].deviceIp).toBe("10.0.0.9"); // resolved live, never stale
    });
});

describe("DeviceStore.identityDetail (commit N)", () => {
    const UNIVERSAL = "B8:27:EB:00:11:22:33";

    test("after a scan: record + UUID + observations, history still empty", () => {
        const { store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", hostname: "nas.local", mac: UNIVERSAL }]);

        const detail = store.identityDetail("10.0.0.5");
        expect(detail).not.toBeNull();
        expect(detail!.device.ip).toBe("10.0.0.5");
        expect(typeof detail!.deviceId).toBe("string");
        expect(detail!.deviceId!.length).toBeGreaterThan(0);

        const byKind = new Map(detail!.identities.map((o) => [o.kind, o]));
        expect(byKind.get("ip")?.value).toBe("10.0.0.5");
        expect(byKind.get("mac")?.value).toBe(UNIVERSAL);
        expect(byKind.get("hostname")?.value).toBe("nas.local");
        expect(detail!.identities.every((o) => o.observationSource === "scan")).toBe(true);
        expect(detail!.events).toEqual([]); // nothing has mutated yet
    });

    test("a DHCP move keeps the UUID; ip_changed history and both-IP observations follow", () => {
        const { store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);
        const before = store.identityDetail("10.0.0.5");

        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: UNIVERSAL }]);
        const after = store.identityDetail("10.0.0.9");

        expect(after).not.toBeNull();
        expect(store.identityDetail("10.0.0.5")).toBeNull(); // the old key is gone
        expect(after!.deviceId).toBe(before!.deviceId); // same permanent identity
        const moved = after!.events.find((e) => e.kind === "ip_changed");
        expect(moved).toBeDefined();
        expect(moved!.evidence).toMatchObject({ from: "10.0.0.5", to: "10.0.0.9" });
        expect(after!.deviceId).toBe(moved!.deviceId); // events carry their device id
        const ips = after!.identities.filter((o) => o.kind === "ip").map((o) => o.value);
        expect(ips).toContain("10.0.0.5"); // where the device lived
        expect(ips).toContain("10.0.0.9"); // where it lives now
    });

    test("a contested device surfaces its flag and ambiguity evidence", () => {
        const { store } = persistedStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: "F2:AA:BB:CC:DD:EE" }]);
        store.applyScan("10.0.0.0/24", T1, [{ ip: "10.0.0.9", mac: "F2:AA:BB:CC:DD:EE" }]);

        const detail = store.identityDetail("10.0.0.5");
        expect(detail!.device.identityAmbiguous).toBe(true);
        const detected = detail!.events.find((e) => e.kind === "ambiguity_detected");
        expect(detected).toBeDefined();
        expect(detected!.evidence.reason).toBe("locally_administered_mac_collision");
        expect(detected!.evidence.peerIp).toBe("10.0.0.9");
    });

    test("unknown IP yields null", () => {
        const { store } = persistedStore();
        expect(store.identityDetail("10.0.0.99")).toBeNull();
    });

    test("in-memory store answers honestly: no UUID, no observations, no history", () => {
        const store = new DeviceStore();
        store.applyScan("10.0.0.0/24", T0, [{ ip: "10.0.0.5", mac: UNIVERSAL }]);

        const detail = store.identityDetail("10.0.0.5");
        expect(detail).not.toBeNull();
        expect(detail!.device.ip).toBe("10.0.0.5");
        expect(detail!.deviceId).toBeNull();
        expect(detail!.identities).toEqual([]);
        expect(detail!.events).toEqual([]);
    });
});
