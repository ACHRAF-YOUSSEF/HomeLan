/** Small shared UI utilities used by every view. */

import type { IconNode } from "./types-icons";

/** Renders a lucide IconNode array as an inline SVG string. */
export function iconSvg(nodes: IconNode, cls = "", size = 16): string {
    const paths = nodes
        .map(([tag, attrs]) => {
            const a = Object.entries(attrs)
                .map(([k, v]) => `${k}="${v}"`)
                .join(" ");
            return `<${tag} ${a}/>`;
        })
        .join("");
    return `<svg class="icon ${cls}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}

/** Escapes user-supplied text before it enters innerHTML. */
export function esc(text: unknown): string {
    return String(text ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
}

/** Human-readable byte size. */
export function fmtBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes < 0) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024;
        unit++;
    }
    return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

/** Relative time for audit/history entries. */
export function timeAgo(iso: string | undefined | null): string {
    if (!iso) return "never";
    const ms = Date.now() - Date.parse(iso);
    if (Number.isNaN(ms)) return "?";
    const s = Math.round(ms / 1000);
    if (s < 60) return `${Math.max(s, 1)}s ago`;
    const m = Math.round(s / 60);
    if (m < 60) return `${m}m ago`;
    const h = Math.round(m / 60);
    if (h < 48) return `${h}h ago`;
    return `${Math.round(h / 24)}d ago`;
}

export function fmtDateTime(iso: string | undefined | null): string {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

let toastRoot: HTMLElement | null = null;

function ensureToastRoot(): HTMLElement {
    if (!toastRoot) {
        toastRoot = document.createElement("div");
        toastRoot.id = "toasts";
        document.body.append(toastRoot);
    }
    return toastRoot;
}

/** Transient notification in the corner of the screen. */
export function toast(message: string, kind: "info" | "success" | "error" = "info", ms = 4000): void {
    const root = ensureToastRoot();
    const node = document.createElement("div");
    node.className = `toast toast-${kind}`;
    node.textContent = message;
    root.append(node);
    setTimeout(() => node.classList.add("toast-out"), ms - 300);
    setTimeout(() => node.remove(), ms);
}

// ---------------------------------------------------------------------------
// Confirmation modal (used before every internet-access control action)
// ---------------------------------------------------------------------------

/**
 * Shows a blocking modal with a danger-style confirm. Resolves true only when
 * the user clicks the affirmative action; Escape/overlay click cancel.
 */
export function confirmModal(opts: { title: string; body: string; confirmLabel?: string; danger?: boolean }): Promise<boolean> {
    return new Promise((resolve) => {
        const overlay = document.createElement("div");
        overlay.className = "modal-overlay";
        overlay.innerHTML = `
            <div class="modal" role="dialog" aria-modal="true" aria-label="${esc(opts.title)}">
                <h3>${esc(opts.title)}</h3>
                <div class="modal-body">${opts.body}</div>
                <div class="modal-actions">
                    <button class="btn" data-act="cancel">Cancel</button>
                    <button class="btn ${opts.danger ? "btn-danger" : "btn-primary"}" data-act="confirm">${esc(opts.confirmLabel ?? "Confirm")}</button>
                </div>
            </div>`;

        const close = (result: boolean) => {
            document.removeEventListener("keydown", onKey);
            overlay.remove();
            resolve(result);
        };
        const onKey = (event: KeyboardEvent) => {
            if (event.key === "Escape") close(false);
        };

        overlay.addEventListener("click", (event) => {
            const target = event.target as HTMLElement;
            if (target === overlay) close(false);
            else if (target.dataset.act === "cancel") close(false);
            else if (target.dataset.act === "confirm") close(true);
        });

        document.addEventListener("keydown", onKey);
        document.body.append(overlay);
    });
}

export interface FormField {
    name: string;
    label: string;
    type?: "text" | "password" | "number" | "checkbox";
    value?: string | number | boolean;
    options?: Array<{ value: string; label: string }>;
    placeholder?: string;
}

/** Modal with a small form; resolves field values on confirm, null on cancel. */
export function formModal(opts: { title: string; fields: FormField[]; confirmLabel?: string }): Promise<Record<string, string> | null> {
    return new Promise((resolve) => {
        const overlay = document.createElement("div");
        overlay.className = "modal-overlay";
        overlay.innerHTML = `
            <div class="modal" role="dialog" aria-modal="true" aria-label="${esc(opts.title)}">
                <h3>${esc(opts.title)}</h3>
                <form data-form="1">
                    ${opts.fields.map((f) => {
                        if (f.type === "checkbox") {
                            return `<div class="field"><label><input type="checkbox" name="${esc(f.name)}" ${f.value ? "checked" : ""} /> ${esc(f.label)}</label></div>`;
                        }
                        const control = f.options
                            ? `<select class="input" name="${esc(f.name)}">${f.options.map((o) => `<option value="${esc(o.value)}" ${String(o.value) === String(f.value ?? "") ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select>`
                            : `<input class="input" name="${esc(f.name)}" type="${f.type ?? "text"}" value="${esc(f.value ?? "")}" placeholder="${esc(f.placeholder ?? "")}" />`;
                        return `<div class="field"><label>${esc(f.label)}</label>${control}</div>`;
                    }).join("")}
                    <div class="modal-actions">
                        <button type="button" class="btn" data-act="cancel">Cancel</button>
                        <button type="submit" class="btn btn-primary">${esc(opts.confirmLabel ?? "Save")}</button>
                    </div>
                </form>
            </div>`;

        const close = (result: Record<string, string> | null) => {
            document.removeEventListener("keydown", onKey);
            overlay.remove();
            resolve(result);
        };
        const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") close(null); };

        const form = overlay.querySelector<HTMLFormElement>('[data-form]')!;
        form.addEventListener("submit", (event) => {
            event.preventDefault();
            const data = new FormData(form);
            const result: Record<string, string> = {};
            for (const field of opts.fields) {
                if (field.type === "checkbox") result[field.name] = data.get(field.name) ? "true" : "false";
                else result[field.name] = String(data.get(field.name) ?? "");
            }
            close(result);
        });

        overlay.addEventListener("click", (event) => {
            const target = event.target as HTMLElement;
            if (target === overlay || target.dataset.act === "cancel") close(null);
        });

        document.addEventListener("keydown", onKey);
        document.body.append(overlay);
        (form.elements[0] as HTMLInputElement | undefined)?.focus();
    });
}