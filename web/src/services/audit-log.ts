import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import type { AuditEntry } from "../shared/types";

/** The fields every audit entry carries, whatever the backing store. */
export interface AuditInput {
    actor: string;
    action: string;
    target?: { ip: string; name?: string } | null;
    detail: string;
    result: "ok" | "error";
    error?: string | null;
}

/**
 * The audit seam services write through and the dashboard reads from.
 * Two implementations exist: {@link AuditLog} (the legacy JSONL file — kept
 * for the migration backup and its tests) and `AuditRepo` (SQLite, the
 * authoritative store since Phase 1). Structural typing keeps them
 * interchangeable; only one is wired into the running server.
 */
export interface AuditSink {
    append(input: AuditInput): AuditEntry;
    readTail(limit?: number): AuditEntry[];
}

/**
 * Append-only JSONL audit log for every administrative and control operation.
 * Entries are never rewritten or deleted by the application; operators who
 * want rotation can manage the file externally (a local admin tool keeps the
 * trail intact by design).
 */
export class AuditLog implements AuditSink {
    constructor(private readonly path: string) {
        mkdirSync(dirname(this.path), { recursive: true });
    }

    /** Appends one entry; returns it so callers can also broadcast it. */
    append(input: AuditInput): AuditEntry {
        const entry: AuditEntry = {
            timestamp: new Date().toISOString(),
            actor: input.actor,
            action: input.action,
            target: input.target ?? null,
            detail: input.detail,
            result: input.result,
            error: input.error ?? null,
        };
        appendFileSync(this.path, JSON.stringify(entry) + "\n", "utf8");
        return entry;
    }

    /** Most recent entries first (the file is read in reverse-chunk fashion). */
    readTail(limit = 200): AuditEntry[] {
        if (!existsSync(this.path)) return [];
        const lines = readFileSync(this.path, "utf8")
            .split("\n")
            .filter((line) => line.trim().length > 0);
        const entries: AuditEntry[] = [];
        for (let i = lines.length - 1; i >= 0 && entries.length < limit; i--) {
            try {
                entries.push(JSON.parse(lines[i]) as AuditEntry);
            } catch {
                // Skip corrupt lines rather than failing the whole log.
            }
        }
        return entries;
    }
}