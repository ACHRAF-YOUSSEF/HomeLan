import { Eye, History, ListFilter, Pencil, Plus, Trash2, Users } from "lucide";
import type { ViewModule } from "../view-types";
import { store } from "../store";
import type {
    DnsCapabilities, DnsClientInfo, DnsFilteringStatus, DnsPolicyPreviewEntry, PolicyAssignmentRecord, PolicyHistoryRecord, PolicyRecord,
} from "../../shared/types";
import { confirmModal, esc, fmtDateTime, iconSvg, toast } from "../ui";
import { DNS_LIMITS_NOTE, syncPoliciesNow, syncStateBadge } from "./dns-shared";

/**
 * DNS Policies view (commits Q+R): the authoritative policy store as the UI
 * sees it — CRUD, preview of effective per-device sets, history, manual sync —
 * plus honest read-only introspection of what the instance actually holds
 * (clients, user rules with ownership badges, lists).
 */

// On-demand provider data + preview, kept outside render() so live re-renders
// (which rebuild .view from state) never wipe loaded results.
let previewData: DnsPolicyPreviewEntry[] | null = null;
let previewError: string | null = null;
let instanceClients: DnsClientInfo[] | null = null;
let instanceClientsError: string | null = null;
let filteringData: DnsFilteringStatus | null = null;
let filteringError: string | null = null;

const module: ViewModule = {
    id: "dns-policies",
    title: "DNS Policies",
    subtitle: "Per-device DNS restrictions. Homelan's database is authoritative; the DNS instance is reconciled to it — never the other way round.",
    icon: ListFilter,

    render(state) {
        const dns = state.dns;
        const policies = state.dnsPolicies;
        if (!dns || !policies) return `<p class="dim">loading…</p>`;

        const drift = policies.syncState !== null && policies.syncState.policyRevision !== policies.revision;

        return `
        <div class="notice">${DNS_LIMITS_NOTE}</div>

        <div class="card">
            <h3>${iconSvg(ListFilter, "", 15)} Policies</h3>
            <p class="card-sub">
                revision ${policies.revision} · ${syncStateBadge(policies.syncState)}
                ${drift ? `· <span style="color:var(--warn)">changes since the last sync converge on the timer, or press “Sync now”</span>` : ""}
            </p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
                <button class="btn btn-sm btn-primary" type="button" data-act="pol-new">${iconSvg(Plus, "", 12)} New policy</button>
                <button class="btn btn-sm" type="button" data-act="pol-preview">${iconSvg(Eye, "", 12)} Preview effective sets</button>
                <button class="btn btn-sm" type="button" data-act="pol-sync">${iconSvg(History, "", 12)} Sync now</button>
            </div>
            ${policies.policies.length === 0
                ? `<p class="dim">No policies yet. A policy blocks or allows bare domains for the devices/groups it is assigned to — the engine turns them into per-client DNS rules on the instance.</p>`
                : policies.policies.map(policyCard).join("")}
            <div id="preview-box" style="margin-top:12px">${previewBlock()}</div>
        </div>

        <div class="grid cols-2" style="margin-top:16px">
            <div class="card">
                <h3>${iconSvg(Users, "", 15)} Instance clients</h3>
                <p class="card-sub">Persistent clients of the DNS instance. Homelan-managed clients (name prefix <span class="mono">homelan-</span>) are registered and maintained by policy sync; operator clients are never touched.</p>
                ${capsHintOrButton(dns, "clients", "Load clients", "ic-load")}
                <div id="ic-box" style="margin-top:10px">${instanceClients ? clientsTable(instanceClients) : instanceClientsError ? `<div class="notice err">${esc(instanceClientsError)}</div>` : ""}</div>
            </div>
            <div class="card">
                <h3>${iconSvg(ListFilter, "", 15)} User rules & lists</h3>
                <p class="card-sub">What the instance actually holds. Homelan owns the user-rule slot only when every rule there is one it applied — foreign rules are reported, never clobbered.</p>
                ${capsHintOrButton(dns, "filtering", "Load rules & lists", "fil-load")}
                <div id="fil-box" style="margin-top:10px">${filteringData ? filteringBlock(filteringData, policies.syncState?.appliedRules ?? []) : filteringError ? `<div class="notice err">${esc(filteringError)}</div>` : ""}</div>
            </div>
        </div>`;
    },

    bind(root) {
        // Delegated from the .view section (fresh on every render): the root
        // element persists across live re-renders, so binding on it directly
        // would stack listeners.
        const view = root.querySelector(".view");
        view?.addEventListener("click", (event) => {
            const btn = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-act]");
            if (!btn) return;
            const { act } = btn.dataset;
            const id = btn.dataset.id ?? "";

            if (act === "pol-new") void createPolicy();
            else if (act === "pol-edit") {
                const policy = store.state.dnsPolicies?.policies.find((p) => p.id === id);
                if (policy) void editPolicy(policy);
            } else if (act === "pol-del") void deletePolicy(id);
            else if (act === "pol-history") void showHistory(id);
            else if (act === "pol-preview") void loadPreview(root);
            else if (act === "pol-sync") void syncPoliciesNow();
            else if (act === "ic-load") void loadInstanceClients(root);
            else if (act === "fil-load") void loadFiltering(root);
        });
    },
};

/** Capability hint or load button for the two introspection cards. */
function capsHintOrButton(dns: { capabilities?: DnsCapabilities | null }, cap: "clients" | "filtering", label: string, act: string): string {
    if (!dns.capabilities) return `<p class="dim">Run <strong>Test connection</strong> on the DNS view first — capabilities are detected, never assumed.</p>`;
    if (!dns.capabilities[cap]) return `<p class="dim">The connected instance does not serve this subsystem.</p>`;
    return `<button class="btn btn-sm" type="button" data-act="${act}">${esc(label)}</button>`;
}

// ---------------------------------------------------------------------------
// Policy cards
// ---------------------------------------------------------------------------

function policyCard(policy: PolicyRecord): string {
    const blocks = policy.spec.blockDomains.length;
    const allows = policy.spec.allowDomains.length;
    return `
    <div style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-bottom:10px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap">
            <strong>${esc(policy.name)}</strong>
            <span class="badge">${esc(policy.kind)}</span>
            <span style="flex:1"></span>
            <button class="btn btn-sm btn-ghost" type="button" data-act="pol-edit" data-id="${esc(policy.id)}" title="Edit">${iconSvg(Pencil, "", 13)}</button>
            <button class="btn btn-sm btn-ghost" type="button" data-act="pol-history" data-id="${esc(policy.id)}" title="History">${iconSvg(History, "", 13)}</button>
            <button class="btn btn-sm btn-ghost" type="button" data-act="pol-del" data-id="${esc(policy.id)}" title="Delete">${iconSvg(Trash2, "", 13)}</button>
        </div>
        <details>
            <summary class="card-sub" style="cursor:pointer">blocks ${blocks} · allows ${allows} · ${policy.assignments.length} assignment(s)</summary>
            <div style="margin-top:8px">
                ${blocks > 0 ? `<p class="card-sub" style="margin:2px 0">Block:</p>${policy.spec.blockDomains.map((d) => `<span class="badge mono" style="margin:2px">${esc(d)}</span>`).join("")}` : `<p class="card-sub" style="margin:2px 0">No block domains.</p>`}
                ${allows > 0 ? `<p class="card-sub" style="margin:8px 0 2px">Allow:</p>${policy.spec.allowDomains.map((d) => `<span class="badge mono ok" style="margin:2px">${esc(d)}</span>`).join("")}` : ""}
                ${policy.assignments.length > 0 ? `<p class="card-sub" style="margin:8px 0 2px">Assigned to:</p><ul style="margin:2px 0 0 18px;font-size:12.5px;color:var(--text-dim)">${policy.assignments.map(assignmentLine).join("")}</ul>` : `<p class="card-sub" style="margin:8px 0 0">Not assigned to anything yet.</p>`}
                <p class="card-sub" style="margin-top:8px">created ${esc(fmtDateTime(policy.createdAt))} · updated ${esc(fmtDateTime(policy.updatedAt))}${policy.createdBy ? ` · by ${esc(policy.createdBy)}` : ""}</p>
            </div>
        </details>
    </div>`;
}

function assignmentLine(a: PolicyAssignmentRecord): string {
    const window = a.validFrom || a.validUntil
        ? ` <span class="dim">(${esc(a.validFrom ? fmtDateTime(a.validFrom) : "start")} → ${esc(a.validUntil ? fmtDateTime(a.validUntil) : "end")})</span>`
        : "";
    const priority = a.priority !== 0 ? ` <span class="dim">priority ${a.priority}</span>` : "";
    return `<li>${esc(targetLabel(a))}${priority}${window}</li>`;
}

/** Resolves an assignment target to a human label from the store. */
function targetLabel(a: PolicyAssignmentRecord): string {
    if (a.targetType === "group") {
        const group = store.state.groups.find((g) => g.id === a.targetId);
        return `group: ${group ? group.name : a.targetId}`;
    }
    const device = store.state.devices.find((d) => d.id === a.targetId);
    if (device) return `device: ${device.name ?? device.hostname ?? device.ip} (${device.ip})`;
    return `device: ${a.targetId}`;
}

async function deletePolicy(id: string): Promise<void> {
    const policy = store.state.dnsPolicies?.policies.find((p) => p.id === id);
    const ok = await confirmModal({
        title: `Delete policy "${policy?.name ?? id}"?`,
        danger: true,
        confirmLabel: "Delete",
        body: "<p>The policy and its assignments are removed from Homelan's store; the next reconcile stops enforcing them. The change history survives the deletion. DNS-level rules already written to the instance stay until the next sync removes them.</p>",
    });
    if (!ok) return;
    try {
        await store.request<unknown>(`/api/v1/dns/policies/${encodeURIComponent(id)}`, { method: "DELETE" });
        toast("Policy deleted — the next sync stops enforcing it");
        await store.refreshDnsPolicies();
    } catch (error) { toast((error as Error).message, "error"); }
}

// ---------------------------------------------------------------------------
// Policy editor (custom modal: name + domain lists + dynamic assignment rows)
// ---------------------------------------------------------------------------

/** What one assignment row of the modal holds while being edited. */
interface AssignmentDraft {
    targetType: "device" | "group";
    targetId: string;
    priority: string;
    validFrom: string;
    validUntil: string;
}

/** What the modal opens with (prefill): domains as raw textarea text. */
interface PolicyEditorDraft {
    name: string;
    blockDomains: string;
    allowDomains: string;
    assignments: AssignmentDraft[];
}

/** The modal's resolved, validated payload (null = cancelled). */
interface PolicySubmitDraft {
    name: string;
    blockDomains: string[];
    allowDomains: string[];
    assignments: Array<{ targetType: "device" | "group"; targetId: string; priority: number; validFrom: string | null; validUntil: string | null }>;
}

function isoToLocalInput(iso: string | null): string {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n: number): string => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** "" / invalid → undefined; empty → null; valid → ISO string. */
function localInputToIso(value: string): string | null | undefined {
    if (!value.trim()) return null;
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function parseDomains(text: string): string[] {
    return [...new Set(text.split(/[\s,]+/).map((d) => d.trim().toLowerCase()).filter(Boolean))];
}

function targetOptions(targetType: "device" | "group", selected: string): string {
    if (targetType === "group") {
        const groups = store.state.groups;
        return groups.length === 0
            ? `<option value="">no groups exist</option>`
            : groups.map((g) => `<option value="${esc(g.id)}" ${g.id === selected ? "selected" : ""}>${esc(g.name)}</option>`).join("");
    }
    const devices = store.state.devices.filter((d) => d.id);
    return devices.length === 0
        ? `<option value="">no identified devices</option>`
        : devices.map((d) => `<option value="${esc(d.id ?? "")}" ${d.id === selected ? "selected" : ""}>${esc(d.name ?? d.hostname ?? d.ip)} (${esc(d.ip)})</option>`).join("");
}

function assignmentRowHtml(a: AssignmentDraft): string {
    return `
    <div data-row style="display:flex;gap:6px;margin-bottom:6px;align-items:center;flex-wrap:wrap">
        <select data-kind class="input" style="width:110px">
            <option value="device" ${a.targetType === "device" ? "selected" : ""}>device</option>
            <option value="group" ${a.targetType === "group" ? "selected" : ""}>group</option>
        </select>
        <select data-target class="input" style="max-width:220px">${targetOptions(a.targetType, a.targetId)}</select>
        <input data-priority class="input mono" type="number" style="width:76px" value="${esc(a.priority)}" title="priority (higher orders first)" />
        <input data-from class="input" type="datetime-local" style="width:180px" value="${esc(a.validFrom)}" title="valid from (optional)" />
        <input data-until class="input" type="datetime-local" style="width:180px" value="${esc(a.validUntil)}" title="valid until (optional)" />
        <button type="button" class="btn btn-sm btn-ghost" data-act="remove-row" title="Remove">×</button>
    </div>`;
}

/** Opens the create/edit modal; resolves the parsed draft, or null on cancel. */
function openPolicyEditor(existing: PolicyRecord | null): Promise<PolicySubmitDraft | null> {
    return new Promise((resolve) => {
        const draft: PolicyEditorDraft = existing
            ? {
                name: existing.name,
                blockDomains: existing.spec.blockDomains.join("\n"),
                allowDomains: existing.spec.allowDomains.join("\n"),
                assignments: existing.assignments.map((a) => ({
                    targetType: a.targetType,
                    targetId: a.targetId,
                    priority: String(a.priority),
                    validFrom: isoToLocalInput(a.validFrom),
                    validUntil: isoToLocalInput(a.validUntil),
                })),
            }
            : { name: "", blockDomains: "", allowDomains: "", assignments: [] };

        const overlay = document.createElement("div");
        overlay.className = "modal-overlay";
        overlay.innerHTML = `
            <div class="modal" role="dialog" aria-modal="true" style="max-width:720px;width:95vw">
                <h3>${existing ? "Edit policy" : "New DNS policy"}</h3>
                <form data-form>
                    <div class="field">
                        <label for="pe-name">Name</label>
                        <input id="pe-name" class="input" name="name" value="${esc(draft.name)}" placeholder="e.g. Kids devices — ads" required />
                    </div>
                    <div class="field">
                        <label for="pe-block">Block domains <span class="dim">(bare domains, one per line — a blocked domain and all its subdomains fail to resolve for the assigned devices)</span></label>
                        <textarea id="pe-block" class="input mono" name="block" rows="4" placeholder="doubleclick.net&#10;ads.example.com">${esc(draft.blockDomains)}</textarea>
                    </div>
                    <div class="field">
                        <label for="pe-allow">Allow domains <span class="dim">(cancel blocks for assigned devices; an allow wins across all profiles)</span></label>
                        <textarea id="pe-allow" class="input mono" name="allow" rows="3" placeholder="safe.example.com">${esc(draft.allowDomains)}</textarea>
                    </div>
                    <div class="field">
                        <label>Assignments</label>
                        <div data-rows>${draft.assignments.map(assignmentRowHtml).join("") || `<p class="dim" style="font-size:12.5px">No assignments — the policy enforces nothing until devices or groups are added.</p>`}</div>
                        <button type="button" class="btn btn-sm" data-act="add-row">＋ Add assignment</button>
                    </div>
                    <div class="modal-actions">
                        <button type="button" class="btn" data-act="cancel">Cancel</button>
                        <button type="submit" class="btn btn-primary">${existing ? "Save changes" : "Create policy"}</button>
                    </div>
                </form>
            </div>`;

        const rowsEl = overlay.querySelector<HTMLElement>("[data-rows]")!;
        const form = overlay.querySelector<HTMLFormElement>("[data-form]")!;

        const close = (result: PolicySubmitDraft | null): void => {
            document.removeEventListener("keydown", onKey);
            overlay.remove();
            resolve(result);
        };
        const onKey = (event: KeyboardEvent): void => { if (event.key === "Escape") close(null); };

        overlay.addEventListener("click", (event) => {
            const target = event.target as HTMLElement;
            if (target === overlay) { close(null); return; }
            const act = target.closest<HTMLElement>("[data-act]")?.dataset.act;
            if (act === "cancel") close(null);
            else if (act === "add-row") {
                rowsEl.querySelector(".dim")?.remove();
                rowsEl.insertAdjacentHTML("beforeend", assignmentRowHtml({ targetType: "device", targetId: "", priority: "0", validFrom: "", validUntil: "" }));
            } else if (act === "remove-row") target.closest("[data-row]")?.remove();
        });

        // Keep the target select in sync with the kind select.
        overlay.addEventListener("change", (event) => {
            const kindSelect = (event.target as HTMLElement).closest?.("select[data-kind]");
            if (!(kindSelect instanceof HTMLSelectElement)) return;
            const target = kindSelect.parentElement?.querySelector<HTMLSelectElement>("select[data-target]");
            if (target) {
                const kind = kindSelect.value === "group" ? "group" : "device";
                target.innerHTML = targetOptions(kind, "");
            }
        });

        form.addEventListener("submit", (event) => {
            event.preventDefault();
            const name = String(new FormData(form).get("name") ?? "").trim();
            if (!name) { toast("Name is required", "error"); return; }

            const blockDomains = parseDomains(String(new FormData(form).get("block") ?? ""));
            const allowDomains = parseDomains(String(new FormData(form).get("allow") ?? ""));
            const overlap = blockDomains.filter((d) => allowDomains.includes(d));
            if (overlap.length > 0) { toast(`A domain cannot be in both lists: ${overlap.join(", ")}`, "error", 6000); return; }

            const assignments: PolicySubmitDraft["assignments"] = [];
            let invalid = false;
            for (const row of rowsEl.querySelectorAll<HTMLElement>("[data-row]")) {
                const kind = row.querySelector<HTMLSelectElement>("select[data-kind]")?.value === "group" ? "group" : "device";
                const targetId = row.querySelector<HTMLSelectElement>("select[data-target]")?.value ?? "";
                const priority = Number(row.querySelector<HTMLInputElement>("input[data-priority]")?.value ?? "0");
                const validFrom = localInputToIso(row.querySelector<HTMLInputElement>("input[data-from]")?.value ?? "");
                const validUntil = localInputToIso(row.querySelector<HTMLInputElement>("input[data-until]")?.value ?? "");
                if (validFrom === undefined || validUntil === undefined || !targetId) { invalid = true; continue; }
                assignments.push({ targetType: kind, targetId, priority: Number.isFinite(priority) ? Math.trunc(priority) : 0, validFrom, validUntil });
            }
            if (invalid) { toast("Each assignment needs a target and valid dates", "error", 6000); return; }

            close({ name, blockDomains, allowDomains, assignments });
        });

        document.addEventListener("keydown", onKey);
        document.body.append(overlay);
    });
}

async function createPolicy(): Promise<void> {
    const draft = await openPolicyEditor(null);
    if (draft) await submitPolicyDraft(null, draft);
}

async function editPolicy(policy: PolicyRecord): Promise<void> {
    const draft = await openPolicyEditor(policy);
    if (draft) await submitPolicyDraft(policy, draft);
}

async function submitPolicyDraft(existing: PolicyRecord | null, draft: PolicySubmitDraft): Promise<void> {
    const body = {
        name: draft.name,
        spec: { blockDomains: draft.blockDomains, allowDomains: draft.allowDomains },
        assignments: draft.assignments,
    };
    try {
        if (existing) await store.request<unknown>(`/api/v1/dns/policies/${encodeURIComponent(existing.id)}`, { method: "PUT", body });
        else await store.request<unknown>("/api/v1/dns/policies", { method: "POST", body });
        toast(existing ? "Policy updated — the next sync converges the instance" : "Policy created — the timer sync enforces it, or press “Sync now”");
        await store.refreshDnsPolicies();
    } catch (error) { toast((error as Error).message, "error", 6000); }
}

// ---------------------------------------------------------------------------
// Preview / history / introspection
// ---------------------------------------------------------------------------

function previewBlock(): string {
    if (previewError !== null) return `<div class="notice err">${esc(previewError)}</div>`;
    if (previewData === null) return "";
    if (previewData.length === 0) return `<p class="dim">No effective sets: no policy assignments resolve to existing devices.</p>`;
    const rows = previewData.map((entry) => `
        <tr>
            <td>${esc(entry.deviceName ?? "—")} <span class="mono dim" style="font-size:11px">${esc(entry.ip)}</span></td>
            <td class="mono" style="font-size:12px">${esc(entry.clientName)}</td>
            <td>${entry.blockDomains.length > 0 ? entry.blockDomains.map((d) => `<span class="badge mono" style="margin:2px">${esc(d)}</span>`).join("") : `<span class="dim">none</span>`}</td>
            <td>${entry.allowDomains.length > 0 ? entry.allowDomains.map((d) => `<span class="badge mono ok" style="margin:2px">${esc(d)}</span>`).join("") : `<span class="dim">none</span>`}</td>
        </tr>`).join("");
    return `
        <p class="card-sub">What enforcement WOULD look like right now (computed from the database — nothing was written to the instance):</p>
        <div class="table-wrap"><table class="data"><thead><tr><th>Device</th><th>DNS client</th><th>Block</th><th>Allow</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

async function loadPreview(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#preview-box");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span> Computing…`;
    try {
        const { preview } = await store.request<{ preview: DnsPolicyPreviewEntry[] }>("/api/v1/dns/policies/preview");
        previewData = preview;
        previewError = null;
        box.innerHTML = previewBlock();
    } catch (error) {
        previewData = null;
        previewError = (error as Error).message;
        box.innerHTML = previewBlock();
    }
}

async function showHistory(policyId: string): Promise<void> {
    try {
        const { history } = await store.request<{ history: PolicyHistoryRecord[] }>(`/api/v1/dns/policies/${encodeURIComponent(policyId)}/history`);
        const overlay = document.createElement("div");
        overlay.className = "modal-overlay";
        const entries = history.length === 0
            ? `<p class="dim">No history recorded.</p>`
            : history.map((entry) => `
                <div style="border-bottom:1px solid var(--border);padding:8px 0">
                    <span class="badge">${esc(entry.action)}</span>
                    <span class="dim">${esc(entry.actor)}</span> · ${esc(fmtDateTime(entry.at))}
                    ${entry.diff !== null ? `<details style="margin-top:4px"><summary class="card-sub" style="cursor:pointer">diff</summary><pre class="mono" style="font-size:11px;overflow-x:auto;white-space:pre-wrap">${esc(JSON.stringify(entry.diff, null, 2))}</pre></details>` : ""}
                </div>`).join("");
        overlay.innerHTML = `
            <div class="modal" role="dialog" aria-modal="true" style="max-width:640px;width:95vw;max-height:80vh;overflow-y:auto">
                <h3>Policy history</h3>
                ${entries}
                <div class="modal-actions"><button type="button" class="btn" data-act="cancel">Close</button></div>
            </div>`;
        const close = (): void => {
            document.removeEventListener("keydown", onKey);
            overlay.remove();
        };
        const onKey = (event: KeyboardEvent): void => { if (event.key === "Escape") close(); };
        overlay.addEventListener("click", (event) => {
            const target = event.target as HTMLElement;
            if (target === overlay || target.closest('[data-act="cancel"]')) close();
        });
        document.addEventListener("keydown", onKey);
        document.body.append(overlay);
    } catch (error) { toast((error as Error).message, "error"); }
}

async function loadInstanceClients(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#ic-box");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span>`;
    try {
        const { clients } = await store.request<{ clients: DnsClientInfo[] }>("/api/v1/dns/clients");
        instanceClients = clients;
        instanceClientsError = null;
        box.innerHTML = clientsTable(clients);
    } catch (error) {
        instanceClients = null;
        instanceClientsError = (error as Error).message;
        box.innerHTML = `<div class="notice err">${esc(instanceClientsError)}</div>`;
    }
}

function clientsTable(clients: DnsClientInfo[]): string {
    if (clients.length === 0) return `<p class="dim">The instance has no persistent clients.</p>`;
    const rows = clients.map((client) => {
        const managed = client.name.startsWith("homelan-");
        return `<tr>
            <td>${esc(client.name)} ${managed ? `<span class="badge ok" title="Registered and maintained by Homelan's policy sync">Homelan</span>` : `<span class="badge" title="Not written by Homelan — policy sync never touches it">operator</span>`}</td>
            <td class="mono dim" style="font-size:12px">${esc(client.ids.join(", ") || "—")}</td>
            <td>${client.filteringEnabled ? `<span class="badge ok">filtering on</span>` : `<span class="badge warn">filtering off</span>`}</td>
        </tr>`;
    }).join("");
    return `<div class="table-wrap"><table class="data"><thead><tr><th>Client</th><th>IDs</th><th>Filtering</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

async function loadFiltering(root: Element): Promise<void> {
    const box = root.querySelector<HTMLElement>("#fil-box");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span>`;
    try {
        filteringData = await store.request<DnsFilteringStatus>("/api/v1/dns/filtering");
        filteringError = null;
        box.innerHTML = filteringBlock(filteringData, store.state.dnsPolicies?.syncState?.appliedRules ?? []);
    } catch (error) {
        filteringData = null;
        filteringError = (error as Error).message;
        box.innerHTML = `<div class="notice err">${esc(filteringError)}</div>`;
    }
}

function filteringBlock(status: DnsFilteringStatus, appliedRules: string[]): string {
    const applied = new Set(appliedRules);
    const ruleRows = status.userRules.length === 0
        ? `<p class="dim">No user rules on the instance.</p>`
        : `<div class="table-wrap"><table class="data"><tbody>${status.userRules.map((rule) => `
            <tr>
                <td class="mono" style="font-size:12px">${esc(rule)}</td>
                <td>${applied.has(rule)
                    ? `<span class="badge ok" title="One of the rules Homelan's last sync applied">Homelan</span>`
                    : `<span class="badge warn" title="Not written by Homelan — sync refuses to clobber rules it did not apply">operator</span>`}</td>
            </tr>`).join("")}</tbody></table></div>`;

    const listRows = (lists: DnsFilteringStatus["blocklists"]): string =>
        lists.length === 0
            ? `<p class="dim" style="font-size:12.5px">none</p>`
            : `<ul style="margin:4px 0 0 18px;font-size:12.5px;color:var(--text-dim)">${lists.map((l) => `<li>${esc(l.name ?? l.url)} ${l.enabled ? "" : `<span class="badge">disabled</span>`} <span class="dim mono" style="font-size:11px">${l.rulesCount} rules</span></li>`).join("")}</ul>`;

    return `
        <p class="card-sub" style="margin-bottom:4px">User rules:</p>
        ${ruleRows}
        <p class="card-sub" style="margin:10px 0 0">Blocklists:</p>${listRows(status.blocklists)}
        <p class="card-sub" style="margin:10px 0 0">Allowlists:</p>${listRows(status.allowlists)}
        <p class="card-sub" style="margin-top:10px">Filter auto-refresh every ${status.interval}h · filtering ${status.enabled ? "enabled" : "disabled"}</p>`;
}

export default module;