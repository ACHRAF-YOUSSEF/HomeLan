import type {
    AuditEntry, DeviceGroup, DeviceRecord, HistoryScan, NetworkInfo, RouterStatus, ScanMergeReport, ScheduledAction, WatchStatus,
} from "../shared/types";
import { toast } from "./ui";

export interface AppState {
    token: string | null;
    devices: DeviceRecord[];
    groups: DeviceGroup[];
    info: NetworkInfo | null;
    watch: WatchStatus | null;
    router: RouterStatus | null;
    audit: AuditEntry[];
    schedules: ScheduledAction[];
    history: HistoryScan[];
    sseConnected: boolean;
    /** Most recent scan-merge report (live feed for the Monitoring view). */
    lastScanReport: ScanMergeReport | null;
}

type Listener = (event?: { type: string }) => void;

const TOKEN_KEY = "portwatch.token";

/** SSE frames carry a `{type, payload}` envelope; handlers need the payload. */
function ssePayload<T>(raw: MessageEvent): T {
    return (JSON.parse(String(raw.data)) as { payload: T }).payload;
}

class Store {
    readonly state: AppState = {
        token: localStorage.getItem(TOKEN_KEY),
        devices: [], groups: [], info: null, watch: null, router: null, audit: [], schedules: [], history: [],
        sseConnected: false,
        lastScanReport: null,
    };

    private listeners = new Set<Listener>();
    private events: EventSource | null = null;
    private renderTimer: ReturnType<typeof setTimeout> | null = null;
    private bootstrapped = false;
    /** True once the live stream dropped; triggers a state pull on the next open. */
    private sseWasDown = false;

    // ------------------------------------------------------------------ plumbing

    subscribe(listener: Listener): () => void {
        this.listeners.add(listener);
        return () => this.listeners.delete(listener);
    }

    /** Trailing-edge notify so live scans don't thrash the DOM. */
    private notify(event?: { type: string }): void {
        if (this.renderTimer) clearTimeout(this.renderTimer);
        this.renderTimer = setTimeout(() => {
            for (const listener of this.listeners) listener(event);
        }, 120);
    }

    // ------------------------------------------------------------------ http

    async request<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
        const headers: Record<string, string> = {};
        if (init.body !== undefined) headers["Content-Type"] = "application/json";
        if (this.state.token) headers.Authorization = `Bearer ${this.state.token}`;

        const response = await fetch(path, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });

        if (!response.ok) {
            let message = `HTTP ${response.status}`;
            let code = "";
            try {
                const data = (await response.json()) as { error?: { code?: string; message?: string } };
                code = data.error?.code ?? "";
                if (data.error?.message) message = data.error.message;
            } catch { /* non-JSON error body */ }
            // Only the dashboard's own auth code means the session died.
            // Router credential gaps (router_auth_required) must not sign
            // the operator out — the dashboard session is still valid.
            if (response.status === 401 && code === "unauthorized" && !path.endsWith("/login")) {
                this.clearSession();
                throw new Error("session expired — please sign in again");
            }
            throw new Error(message);
        }
        if (response.status === 204) return undefined as T;
        const body = (await response.json()) as unknown;
        // The versioned /api/v1 surface wraps successful payloads in
        // `{ data }`; unwrap it so callers keep seeing plain domain types.
        // Error bodies ({error:{code,message}}) never reach this point.
        if (path.startsWith("/api/v1/") && body !== null && typeof body === "object" && "data" in body) {
            return (body as { data: T }).data;
        }
        return body as T;
    }

    // ------------------------------------------------------------------ auth

    async login(password: string): Promise<void> {
        const session = await this.request<{ token: string }>("/api/v1/login", { method: "POST", body: { password } });
        this.state.token = session.token;
        localStorage.setItem(TOKEN_KEY, session.token);
        this.bootstrapped = false; // fresh session → full load below
    }

    clearSession(): void {
        this.state.token = null;
        localStorage.removeItem(TOKEN_KEY);
        this.events?.close();
        this.events = null;
    }

    async logout(): Promise<void> {
        try { await this.request("/api/v1/logout", { method: "POST" }); } catch { /* offline is fine */ }
        this.clearSession();
        toast("Signed out");
    }

    /** Full initial load + live event stream; safe to call repeatedly. */
    async bootstrap(): Promise<void> {
        if (!this.state.token) return;
        this.connectSse();

        const [devices, info, watch, router, audit, schedules, history] = await Promise.allSettled([
            this.request<{ devices: DeviceRecord[]; groups: DeviceGroup[] }>("/api/v1/devices"),
            this.request<NetworkInfo>("/api/v1/info"),
            this.request<WatchStatus>("/api/v1/watch"),
            this.request<RouterStatus & { config?: unknown }>("/api/v1/router"),
            this.request<{ entries: AuditEntry[] }>("/api/v1/audit?limit=100"),
            this.request<{ schedules: ScheduledAction[] }>("/api/v1/schedules"),
            this.request<{ scans: HistoryScan[] }>("/api/v1/history?limit=30"),
        ]);

        const assign = <T>(result: PromiseSettledResult<T>, apply: (value: T) => void): void => {
            if (result.status === "fulfilled") apply(result.value);
            else console.warn("[store] bootstrap failed:", result.reason);
        };

        assign(devices, (v) => { this.state.devices = v.devices; this.state.groups = v.groups ?? []; });
        assign(info, (v) => { this.state.info = v; });
        assign(watch, (v) => { this.state.watch = v; });
        assign(router, (v) => { this.state.router = v; });
        assign(audit, (v) => { this.state.audit = v.entries; });
        assign(schedules, (v) => { this.state.schedules = v.schedules; });
        assign(history, (v) => { this.state.history = v.scans ?? []; });

        this.bootstrapped = true;
        this.notify();
    }

    // ------------------------------------------------------------------ live events

    private connectSse(): void {
        if (this.events || !this.state.token) return;
        this.events = new EventSource(`/api/events?token=${encodeURIComponent(this.state.token)}`);

        this.events.onopen = () => {
            const reconnected = this.sseWasDown;
            this.sseWasDown = false;
            this.state.sseConnected = true;
            this.notify();
            // Broadcasts sent while the stream was down are lost forever —
            // pull a fresh snapshot so the dashboard never stays stale.
            if (reconnected) void this.resyncLiveState();
        };
        this.events.onerror = () => { this.sseWasDown = true; this.state.sseConnected = false; this.notify(); };

        this.events.addEventListener("scan", (raw) => {
            this.applyScanReport(ssePayload<ScanMergeReport>(raw as MessageEvent));
        });
        this.events.addEventListener("watch_state", (raw) => {
            this.state.watch = ssePayload<WatchStatus>(raw as MessageEvent);
            this.notify({ type: "watch_state" });
        });
        this.events.addEventListener("router_status", (raw) => {
            this.state.router = ssePayload<RouterStatus>(raw as MessageEvent);
            this.notify({ type: "router_status" });
        });
        this.events.addEventListener("audit", (raw) => {
            const entry = ssePayload<AuditEntry>(raw as MessageEvent);
            this.state.audit = [entry, ...this.state.audit].slice(0, 200);
            this.notify({ type: "audit" });
        });
        this.events.addEventListener("control", (raw) => {
            const payload = ssePayload<{ ip: string; action: string; ok: boolean }>(raw as MessageEvent);
            if (!payload.ok) toast(`Control failed for ${payload.ip}`, "error");
            // Device rows carry the new internetAccess value after a scan refresh;
            // pull one fresh device list so badges never lag behind control ops.
            void this.refreshDevices();
            this.notify({ type: "control" });
        });
        this.events.addEventListener("inventory_changed", () => { void this.refreshDevices(); });
    }

    private applyScanReport(report: ScanMergeReport): void {
        // The server already merged this sweep into its registry; the client
        // just re-fetches the device list so badges never lag behind events.
        this.state.lastScanReport = report;
        if (report.added.length > 0) toast(`${report.added.length} new device(s) appeared`, "success", 2500);
        void this.refreshDevices();
        this.notify({ type: "scan" });
    }

    async refreshDevices(): Promise<void> {
        try {
            const v = await this.request<{ devices: DeviceRecord[]; groups: DeviceGroup[] }>("/api/v1/devices");
            this.state.devices = v.devices;
            if (v.groups) this.state.groups = v.groups;
            this.notify({ type: "devices" });
        } catch { /* keep last known list */ }
    }

    /** Pull the router status without waiting for the next SSE broadcast. */
    async refreshRouter(): Promise<void> {
        try {
            this.state.router = await this.request<RouterStatus & { config?: unknown }>("/api/v1/router");
            this.notify({ type: "router_status" });
        } catch { /* keep last known status */ }
    }

    /** Re-pull server-side state after an SSE reconnect (missed broadcasts). */
    private async resyncLiveState(): Promise<void> {
        const [router, watch] = await Promise.allSettled([
            this.request<RouterStatus & { config?: unknown }>("/api/v1/router"),
            this.request<WatchStatus>("/api/v1/watch"),
        ]);
        if (router.status === "fulfilled") this.state.router = router.value;
        if (watch.status === "fulfilled") this.state.watch = watch.value;
        await this.refreshDevices();
        this.notify({ type: "resync" });
    }
}

export const store = new Store();