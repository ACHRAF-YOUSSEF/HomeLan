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