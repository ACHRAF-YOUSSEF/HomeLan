import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { DeviceCategory, DeviceGroup, DeviceOverlay } from "../shared/types";

interface InventoryFile {
    overlays?: Record<string, DeviceOverlay>;
    groups?: DeviceGroup[];
}

/**
 * Persistent, admin-managed device metadata (names, categories, trust flags)
 * and device groups. Stored as a small JSON document next to the audit log;
 * merges into the in-memory {@link DeviceStore} on every scan.
 */
export class InventoryService {
    private overlays = new Map<string, DeviceOverlay>();
    private groups: DeviceGroup[] = [];

    constructor(private readonly path: string) {
        this.load();
    }

    // ------------------------------------------------------------------ overlay

    getOverlay(ip: string): DeviceOverlay | undefined {
        return this.overlays.get(ip);
    }

    allOverlays(): ReadonlyMap<string, DeviceOverlay> {
        return this.overlays;
    }

    setName(ip: string, name: string | null): void {
        const current = this.overlays.get(ip) ?? {};
        if (name === null || name.trim() === "") {
            delete current.name;
        } else {
            current.name = name.trim().slice(0, 64);
        }
        this.overlays.set(ip, current);
        this.save();
    }

    setCategory(ip: string, category: DeviceCategory): void {
        const current = this.overlays.get(ip) ?? {};
        current.category = category;
        this.overlays.set(ip, current);
        this.save();
    }

    setTrusted(ip: string, trusted: boolean): void {
        const current = this.overlays.get(ip) ?? {};
        current.trusted = trusted;
        this.overlays.set(ip, current);
        this.save();
    }

    // ------------------------------------------------------------------ groups

    listGroups(): DeviceGroup[] {
        return [...this.groups];
    }

    createGroup(name: string): DeviceGroup {
        const group: DeviceGroup = { id: crypto.randomUUID(), name: name.trim().slice(0, 48), memberIps: [] };
        this.groups.push(group);
        this.save();
        return group;
    }

    removeGroup(id: string): boolean {
        const index = this.groups.findIndex((g) => g.id === id);
        if (index === -1) return false;
        this.groups.splice(index, 1);
        this.save();
        return true;
    }

    addToGroup(groupId: string, ip: string): boolean {
        const group = this.groups.find((g) => g.id === groupId);
        if (!group || group.memberIps.includes(ip)) return false;
        group.memberIps.push(ip);
        this.save();
        return true;
    }

    removeFromGroup(groupId: string, ip: string): boolean {
        const group = this.groups.find((g) => g.id === groupId);
        if (!group) return false;
        const index = group.memberIps.indexOf(ip);
        if (index === -1) return false;
        group.memberIps.splice(index, 1);
        this.save();
        return true;
    }

    // ------------------------------------------------------------------ storage

    private load(): void {
        if (!existsSync(this.path)) return;
        try {
            const file: InventoryFile = JSON.parse(readFileSync(this.path, "utf8"));
            for (const [ip, overlay] of Object.entries(file.overlays ?? {})) {
                this.overlays.set(ip, overlay);
            }
            this.groups = file.groups ?? [];
        } catch {
            // A corrupt inventory must not prevent startup; start empty and
            // report loudly on the next save failure instead.
            console.warn(`[inventory] could not parse ${this.path}; starting with empty inventory`);
        }
    }

    private save(): void {
        mkdirSync(dirname(this.path), { recursive: true });
        const overlays: Record<string, DeviceOverlay> = {};
        for (const [ip, overlay] of this.overlays) overlays[ip] = overlay;
        writeFileSync(this.path, JSON.stringify({ overlays, groups: this.groups }, null, 2) + "\n", "utf8");
    }
}