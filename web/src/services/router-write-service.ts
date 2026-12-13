import { randomUUID } from "node:crypto";
import type { DeviceRecord, RouterWriteApplyResult, RouterWriteGateState, RouterWritePreview } from "../shared/types";
import type { AccessStateSnapshot, ControlTarget } from "../router-integrations/types";
import { HttpError, badRequest } from "../server/routes/http";
import type { AuditSink } from "./audit-log";
import type { ControlService } from "./control-service";
import type { DeviceStore } from "./device-store";
import type { RouterManager } from "./router-manager";

export interface RouterWriteDeps {
    /** The router surface the workflow needs: gate inputs, read-back, writes. */
    router: Pick<RouterManager, "configured" | "safeConfig" | "lastDiagnosticsReport" | "readAccessState">;
    /** Execution goes through the control plane so its invariants (guards,
     *  audit, store state, broadcasts) hold for every applied change. */
    control: ControlService;
    store: DeviceStore;
    audit: AuditSink;
    hub: { broadcast(type: "audit" | "control", payload: unknown): void };
    protectedIps: Set<string>;
    getGatewayIp: () => string | null;
    /** Preview-token lifetime; injectable for tests (default: 10 minutes). */
    tokenTtlMs?: number;
}

interface PendingChange {
    token: string;
    ip: string;
    action: "block" | "unblock";
    requestedBy: string;
    createdAt: number;
    expiresAt: number;
    approvedBy: string | null;
    approvedAt: number | null;
}

const DEFAULT_TOKEN_TTL_MS = 10 * 60 * 1000;

/** MAC comparison key: hex digits only, uppercased (mirrors the providers'
 *  own normalisation so read-back matching never depends on formatting). */
function macKey(mac: string | null | undefined): string | null {
    if (!mac) return null;
    const cleaned = mac.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
    return cleaned.length === 12 ? cleaned : null;
}

function entryMatches(entry: AccessStateSnapshot["entries"][number], target: ControlTarget): boolean {
    const entryMac = macKey(entry.mac);
    const targetMac = macKey(target.mac);
    if (targetMac && entryMac && entryMac === targetMac) return true;
    return Boolean(target.ip && entry.ip && entry.ip === target.ip);
}

/**
 * The staged router-write workflow (Phase 6 commit AD, audit §17.3): every
 * internet-access write runs preview → approve → apply, with read-back
 * verification and rollback when the router disagrees with what the write
 * reported. Nothing is executed without an approved, unexpired token, and
 * the whole path stays disabled until every precondition holds:
 *
 *   1. a router is configured;
 *   2. the provider-level write opt-in (enableFirewallControl) is on — it
 *      ships disabled and must be enabled explicitly, after diagnostics
 *      verify reads on this hardware (§17.1);
 *   3. a diagnostics run happened in THIS server session that authenticated
 *      and reported zero error checks — in-memory evidence only, so a
 *      restart simply requires a fresh run.
 *
 * Verification is read-back based: after a write, the router's own current
 * state is read and compared. A provider without a read-back never yields a
 * claimed "verified"; it yields an honest "unavailable". When read-back
 * contradicts a reported-success write, the inverse operation is attempted
 * (rollback) and its own outcome is audited.
 */
export class RouterWriteService {
    private readonly pending = new Map<string, PendingChange>();
    private readonly tokenTtlMs: number;

    constructor(private readonly deps: RouterWriteDeps) {
        this.tokenTtlMs = deps.tokenTtlMs ?? DEFAULT_TOKEN_TTL_MS;
    }

    // ------------------------------------------------------------------ gate

    /** The honest state of every write precondition, with explicit reasons. */
    gateState(): RouterWriteGateState {
        const reasons: string[] = [];
        const config = this.deps.router.safeConfig();

        if (!this.deps.router.configured || !config) {
            reasons.push("no router configured — save a connection first");
        }
        if (!config?.enableFirewallControl) {
            reasons.push("the router-write opt-in (Enable firewall-rule control) is off — it ships disabled and must be enabled explicitly, after diagnostics verify reads on this hardware");
        }

        const report = this.deps.router.lastDiagnosticsReport();
        if (!report) {
            reasons.push("no diagnostics run in this server session — run the read-only diagnostics first so the write path is never used blind");
        } else if (!report.authenticated) {
            reasons.push("the last diagnostics run did not authenticate — the authenticated read checks are unverified");
        } else if (report.summary.errors > 0) {
            reasons.push(`the last diagnostics run reported ${report.summary.errors} error check(s) — resolve those before writing`);
        }

        return {
            firewallControl: config?.enableFirewallControl === true,
            diagnosticsVerified: Boolean(report && report.authenticated && report.summary.errors === 0),
            ready: reasons.length === 0,
            reasons,
            provider: config?.provider ?? null,
            diagnosticsAt: report?.generatedAt ?? null,
        };
    }

    // ------------------------------------------------------------------ preview

    /**
     * Previews a change: validates the target, states exactly what would
     * happen, reports the gate state, and issues a single-use approval
     * token. Executes nothing.
     */
    preview(actor: string, input: { ip: unknown; action: unknown }): RouterWritePreview {
        const ip = typeof input.ip === "string" ? input.ip.trim() : "";
        if (!ip) badRequest("ip is required");
        const action = input.action === "block" || input.action === "unblock"
            ? input.action
            : badRequest("action must be 'block' or 'unblock'");

        const device = this.assertTarget(ip);
        const gate = this.gateState();

        const now = Date.now();
        const token = randomUUID();
        this.sweepExpired();
        this.pending.set(token, {
            token,
            ip: device.ip,
            action,
            requestedBy: actor,
            createdAt: now,
            expiresAt: now + this.tokenTtlMs,
            approvedBy: null,
            approvedAt: null,
        });

        const label = device.name ?? device.mac ?? device.ip;
        const plannedChange = action === "block"
            ? `Adds ${device.ip} (${label}) to the router's internet blacklist. The device loses internet access; Homelan records the block and verifies it against the router's own read-back, but cannot measure traffic independently.`
            : `Removes ${device.ip} (${label}) from the router's internet blacklist. Recovery of access is not measurable after the fact — the device state stays "unknown" rather than claiming a recovery.`;

        this.audit(actor, `router_write_preview ${device.ip} ${action}`, { ip: device.ip, name: device.name ?? undefined }, `token=${token.slice(0, 8)}… ready=${gate.ready}`, "ok", null);

        return {
            token,
            expiresAt: new Date(now + this.tokenTtlMs).toISOString(),
            ip: device.ip,
            device: { name: device.name ?? null, mac: device.mac ?? null, category: device.category },
            action,
            plannedChange,
            gate,
            warnings: [...gate.reasons],
        };
    }

    // ------------------------------------------------------------------ approve

    /** Explicitly approves a previewed change (same admin session, separate
     *  call — the approval step is a deliberate act, never implicit). */
    approve(actor: string, token: unknown): { token: string; ip: string; action: "block" | "unblock"; approvedBy: string; expiresAt: string } {
        const pending = this.requirePending(token);
        if (pending.approvedBy) {
            throw new HttpError(409, "conflict", "this change is already approved — apply it or let the token expire");
        }
        pending.approvedBy = actor;
        pending.approvedAt = Date.now();

        this.audit(actor, `router_write_approve ${pending.ip} ${pending.action}`, { ip: pending.ip }, `token=${pending.token.slice(0, 8)}…`, "ok", null);

        return {
            token: pending.token,
            ip: pending.ip,
            action: pending.action,
            approvedBy: actor,
            expiresAt: new Date(pending.expiresAt).toISOString(),
        };
    }

    // ------------------------------------------------------------------ apply

    /**
     * Applies an approved change through the control plane, verifies it
     * against the router's read-back, and rolls back (inverse operation)
     * when the router disagrees with the write it reported. The token is
     * consumed once execution is attempted — single use, no retries without
     * a fresh preview.
     */
    async apply(actor: string, token: unknown): Promise<RouterWriteApplyResult> {
        const pending = this.requirePending(token);
        if (!pending.approvedBy) {
            throw new HttpError(409, "conflict", "approve the previewed change before applying it");
        }

        const gate = this.gateState();
        if (!gate.ready) {
            const detail = `refused: ${gate.reasons.join("; ")}`;
            this.audit(actor, `router_write_apply ${pending.ip} ${pending.action}`, { ip: pending.ip }, detail, "error", detail);
            throw new HttpError(409, "conflict", `router writes are not enabled: ${gate.reasons.join("; ")}`);
        }

        // Consume the token: execution is attempted exactly once per token.
        this.pending.delete(pending.token);

        const device = this.deps.store.get(pending.ip);
        const target: ControlTarget = { ip: pending.ip, mac: device?.mac ?? null, name: device?.name ?? null };

        let executed = false;
        let error: string | null = null;
        try {
            await this.deps.control.setInternetAccess(actor, pending.ip, pending.action, true);
            executed = true;
        } catch (err) {
            error = err instanceof Error ? err.message : String(err);
        }

        // Verify against the router's own read-back — never a claimed success.
        let verified: boolean | null = null;
        let verifyDetail = "";
        if (!executed) {
            verifyDetail = "not verified — the router refused the change (see the error)";
        } else {
            try {
                const after = await this.deps.router.readAccessState();
                const present = after.entries.some((entry) => entryMatches(entry, target));
                verified = pending.action === "block" ? present : !present;
                verifyDetail = verified
                    ? pending.action === "block"
                        ? "read-back confirms the device is on the blacklist"
                        : "read-back confirms the device is no longer on the blacklist"
                    : pending.action === "block"
                        ? "read-back did NOT find the device on the blacklist although the write reported success"
                        : "read-back still finds the device on the blacklist although the write reported success";
            } catch (err) {
                verified = null;
                verifyDetail = `verification unavailable — ${err instanceof Error ? err.message : String(err)}`;
            }
        }

        // Rollback: only when read-back positively contradicts the reported
        // result. Attempt the inverse, then re-check and report its own
        // outcome honestly (a failed rollback means: verify manually).
        let rollback: RouterWriteApplyResult["rollback"] = "none";
        let rollbackDetail = "";
        if (verified === false) {
            const inverse = pending.action === "block" ? "unblock" : "block";
            rollback = "attempted";
            rollbackDetail = `router read-back contradicts the ${pending.action} result — attempting the inverse (${inverse})`;
            try {
                await this.deps.control.setInternetAccess(actor, pending.ip, inverse, true);
                const afterRollback = await this.deps.router.readAccessState();
                const present = afterRollback.entries.some((entry) => entryMatches(entry, target));
                const consistent = inverse === "block" ? present : !present;
                rollback = consistent ? "ok" : "failed";
                rollbackDetail += consistent
                    ? `; rollback (${inverse}) applied and read-back is consistent with the pre-change state`
                    : `; rollback (${inverse}) did not produce a consistent read-back — verify the device manually`;
            } catch (err) {
                rollback = "failed";
                rollbackDetail += `; rollback failed: ${err instanceof Error ? err.message : String(err)} — verify the device manually`;
            }
            this.audit(actor, `router_write_rollback ${pending.ip} ${inverse}`, { ip: pending.ip }, rollbackDetail, rollback === "ok" ? "ok" : "error", rollback === "ok" ? null : rollbackDetail);
        } else if (executed && verified === null) {
            rollback = "unavailable";
            rollbackDetail = "no read-back available, so Homelan cannot confirm the change took effect — check the router UI if in doubt";
        }

        this.audit(
            actor,
            `router_write_apply ${pending.ip} ${pending.action}`,
            { ip: pending.ip, name: device?.name ?? undefined },
            `executed=${executed}${error ? ` error=${error}` : ""} verified=${String(verified)} rollback=${rollback}`,
            executed ? "ok" : "error",
            error,
        );

        return { executed, error, verified, verifyDetail, rollback, rollbackDetail };
    }

    // ------------------------------------------------------------------ internals

    private requirePending(token: unknown): PendingChange {
        if (typeof token !== "string" || !token) badRequest("token is required");
        const pending = this.pending.get(token);
        if (!pending) throw new HttpError(404, "not_found", "no such write token — preview the change again");
        if (Date.now() > pending.expiresAt) {
            this.pending.delete(token);
            throw new HttpError(404, "not_found", "the write token expired — preview the change again");
        }
        return pending;
    }

    private sweepExpired(): void {
        const now = Date.now();
        for (const [token, pending] of this.pending) {
            if (now > pending.expiresAt) this.pending.delete(token);
        }
    }

    /** Mirrors ControlService.assertUnprotected so previews state the same
     *  rejections the apply step would hit (kept in sync deliberately). */
    private assertTarget(ip: string): DeviceRecord {
        const gateway = this.deps.getGatewayIp();
        if (this.deps.protectedIps.has(ip) || (gateway !== null && ip === gateway)) {
            throw new HttpError(409, "conflict", `${ip} is protected and cannot be controlled`);
        }
        const device = this.deps.store.get(ip);
        if (!device) throw new HttpError(404, "not_found", `no known device with ip ${ip}`);
        return device;
    }

    private audit(actor: string, action: string, target: { ip: string; name?: string }, detail: string, result: "ok" | "error", error: string | null): void {
        const entry = this.deps.audit.append({ actor, action, target, detail, result, error });
        this.deps.hub.broadcast("audit", entry);
    }
}