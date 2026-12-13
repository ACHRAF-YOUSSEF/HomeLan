import type { AttendanceDeviceRecord, AttendanceEventRecord, ZKTecoIntegrationStatus } from "../shared/types";
import type { AttendanceRepo } from "../db/repos";
import { HttpError, badRequest } from "../server/routes/http";
import { ZKTecoStubProvider, ZKTECO_STUB_REASON } from "../zkteco-integrations/stub";
import { ZKTecoError } from "../zkteco-integrations/types";
import type { AuditSink } from "./audit-log";

/** Same character whitelist the scan path uses for hosts (no shell metachars). */
const HOST_RE = /^[A-Za-z0-9._:-]+$/;

export interface ZKTecoDeps {
    devices: AttendanceRepo;
    audit: AuditSink;
    hub: { broadcast(type: "audit", payload: unknown): void };
    /** Export cap (records); injectable for tests. Oldest records are the
     *  ones omitted when the cap bites, and the export says so. */
    exportMax?: number;
}

export interface AttendanceExport {
    contentType: string;
    body: string;
    filename: string;
    count: number;
    truncated: boolean;
}

/** Lowercase [a-z0-9.-] for filenames; anything else becomes '-'. */
function slug(value: string): string {
    const slugified = value.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");
    return slugified === "" ? "terminal" : slugified;
}

/** RFC4180 quoting: quote when needed, double any embedded quote. */
function csvField(value: string): string {
    return /[",\n\r]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

/** One CSV row value from an unknown JSON value (objects become JSON). */
function csvCell(value: unknown): string {
    if (value === null || value === undefined) return "";
    if (typeof value === "object") return csvField(JSON.stringify(value));
    return csvField(String(value));
}

/**
 * The ZKTeco attendance surface (Phase 7 foundation, commit AE).
 *
 * What is real today: the registration schema (attendance_devices /
 * attendance_events, migration 012), this service, and the API. What is
 * NOT real: any conversation with a terminal. No ZKTeco model has been
 * identified (audit §19: model identification comes first, adapters only
 * for documented protocols), so every connection attempt routes to the
 * stub provider and fails with the same honest reason — a 501 that names
 * the gap, never a simulated success.
 *
 * Privacy invariants (audit §14.6) held by construction: no biometric
 * fields exist anywhere in this layer, record payloads are pointers only,
 * and every state change (and every failed probe) is audited.
 */
export class ZKTecoService {
    constructor(private readonly deps: ZKTecoDeps) {}

    /** The honest integration state: real schema, zero implemented protocols. */
    status(): ZKTecoIntegrationStatus {
        return {
            provider: "zkteco",
            implemented: false,
            reason: ZKTECO_STUB_REASON,
            deviceCount: this.deps.devices.countDevices(),
            eventCount: this.deps.devices.countEvents(),
        };
    }

    /** Registered terminals (registration order). */
    listDevices(): AttendanceDeviceRecord[] {
        return this.deps.devices.listDevices();
    }

    /** One registered terminal by id, or null. */
    getDevice(id: string): AttendanceDeviceRecord | null {
        return this.deps.devices.getDevice(id);
    }

    /** Punch pointers for one terminal (caller 404s unknown devices first). */
    listEvents(deviceId: string, options: { limit?: number; olderThan?: string | null } = {}): AttendanceEventRecord[] {
        return this.deps.devices.listEvents(deviceId, options);
    }

    /**
     * Exports one terminal's punch history as a JSON envelope or CSV
     * (audit §12: export = JSON/CSV per entity). Newest first; when the
     * export cap bites, the OLDEST records are omitted and the export says
     * so (truncated flag + count in JSON, trailing `#` comment in CSV) —
     * an export never silently pretends to be the whole history.
     *
     * Exports carry pointers only: recordRef stays whatever the sync layer
     * stored (a pointer, never a raw payload), and no biometric field
     * exists to leak. The read itself is audited — attendance is personal
     * data and its access trail is as real as its content.
     */
    exportEvents(actor: string, deviceId: string, options: { format?: string } = {}): AttendanceExport {
        const device = this.deps.devices.getDevice(deviceId);
        if (!device) throw new HttpError(404, "not_found", `no attendance terminal with id '${deviceId}'`);

        const format = options.format === "csv" ? "csv" : "json";
        const max = this.deps.exportMax ?? 10_000;
        const total = this.deps.devices.countEvents(deviceId);
        const events = this.deps.devices.listEventsForExport(deviceId, max);
        const truncated = total > events.length;
        const exportedAt = new Date().toISOString();

        this.audit(
            actor,
            "zkteco_events_export",
            `exported terminal '${device.model}' at ${device.host}:${device.port} as ${format}: ${events.length} of ${total} records${truncated ? ` (TRUNCATED, oldest omitted beyond ${max})` : ""}`,
            "ok",
        );

        if (format === "csv") {
            const lines = ["id,at,record_ref"];
            for (const event of events) {
                lines.push([csvField(event.id), csvField(event.at), csvCell(event.recordRef)].join(","));
            }
            if (truncated) {
                lines.push(`# export truncated: ${events.length} of ${total} records exported (newest first; cap ${max} — the oldest ${total - events.length} are omitted, not lost)`);
            }
            return {
                contentType: "text/csv; charset=utf-8",
                body: lines.join("\r\n") + "\r\n",
                filename: `attendance-${slug(device.model)}-${slug(device.host)}.csv`,
                count: events.length,
                truncated,
            };
        }

        const envelope = {
            device: { id: device.id, model: device.model, host: device.host, port: device.port },
            exportedAt,
            count: events.length,
            total,
            truncated,
            events,
        };
        return {
            contentType: "application/json; charset=utf-8",
            body: JSON.stringify(envelope, null, 2),
            filename: `attendance-${slug(device.model)}-${slug(device.host)}.json`,
            count: events.length,
            truncated,
        };
    }

    /**
     * Registers a terminal. The body shape is validated at the v1 boundary;
     * this re-validates the semantics (model present, host characters, port
     * range) so the unversioned surface and direct calls are equally safe,
     * and audits the registration.
     */
    registerDevice(actor: string, input: { model?: unknown; host?: unknown; port?: unknown }): AttendanceDeviceRecord {
        const model = typeof input.model === "string" ? input.model.trim() : "";
        if (model === "") badRequest("model is required");
        if (model.length > 120) badRequest("model is at most 120 characters");

        const host = typeof input.host === "string" ? input.host.trim() : "";
        if (host === "") badRequest("host is required");
        if (!HOST_RE.test(host)) badRequest("host contains unsupported characters");

        let port = 4370; // the ZKTeco comm default — a default, not a verified fact
        if (input.port !== undefined && input.port !== null) {
            if (typeof input.port !== "number" || !Number.isInteger(input.port) || input.port < 1 || input.port > 65_535) {
                badRequest("port must be an integer between 1 and 65535");
            }
            port = input.port;
        }

        const device = this.deps.devices.createDevice({ model, host, port });
        this.audit(actor, "zkteco_device_add", `registered terminal '${device.model}' at ${device.host}:${device.port} (status 'unknown' until first probe)`, "ok");
        return device;
    }

    /** Removes a terminal and its punch history; 404 when nothing matched. */
    removeDevice(actor: string, id: string): void {
        const device = this.deps.devices.getDevice(id);
        if (!device) throw new HttpError(404, "not_found", `no attendance terminal with id '${id}'`);
        const removed = this.deps.devices.deleteDevice(id);
        if (!removed) throw new HttpError(404, "not_found", `no attendance terminal with id '${id}'`);
        this.audit(actor, "zkteco_device_remove", `removed terminal '${device.model}' at ${device.host}:${device.port} (and its punch history)`, "ok");
    }

    /**
     * Connectivity probe against a registered terminal. Today every probe
     * routes to the stub provider and fails honestly; the audit entry
     * records the attempt and its reason either way, so probe history is
     * real even while the protocol layer is empty.
     */
    async testDevice(actor: string, id: string): Promise<{ model: string; firmware?: string }> {
        const device = this.deps.devices.getDevice(id);
        if (!device) throw new HttpError(404, "not_found", `no attendance terminal with id '${id}'`);

        const provider = new ZKTecoStubProvider({ host: device.host, port: device.port, model: device.model });
        try {
            const result = await provider.testConnection();
            // Unreachable today by construction — kept so the call path is
            // complete when a real provider replaces the stub.
            this.deps.devices.setStatus(id, "online");
            this.audit(actor, "zkteco_device_test", `terminal '${device.model}' at ${device.host}:${device.port} answered as '${result.model}'`, "ok");
            return result;
        } catch (error) {
            if (error instanceof ZKTecoError) {
                // The status deliberately stays as it was: a refusal from
                // OUR side (no protocol yet) is not an observation about the
                // terminal. Real providers map unreachable → 'offline' and
                // auth failures → 'error' when they exist.
                this.audit(actor, "zkteco_device_test", `terminal '${device.model}' at ${device.host}:${device.port}`, "error", error.message);
            }
            throw error;
        }
    }

    private audit(actor: string, action: string, detail: string, result: "ok" | "error", error?: string): void {
        const entry = this.deps.audit.append({ actor, action, detail, result, error: error ?? null });
        this.deps.hub.broadcast("audit", entry);
    }
}