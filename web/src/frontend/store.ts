import type {
    AlertRecord, AnnouncementRecord, AuditEntry, DeviceGroup, DeviceRecord, DnsStatus, DnsSyncStateRecord, HistoryScan, NetworkInfo, OfficeProbeResult, OfficeResource, PolicyRecord, RouterStatus, ScanMergeReport, ScheduledAction, SecurityStatusResponse, ServiceSeed, TrafficStatus, UserRole, WatchStatus,
} from "../shared/types";
import { toast } from "./ui";

/** GET /api/v1/dns/policies payload: the store + its revision + sync state. */
export interface DnsPolicyListState {
    policies: PolicyRecord[];
    revision: number;
    syncState: DnsSyncStateRecord | null;
}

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
    /** Well-known port → service-name seeds (labels only; commit L). */
    services: ServiceSeed[];
    /** Unknown-device alerts (commit M); the open ones drive the nav badge. */
    alerts: AlertRecord[];
    /** DNS instance status (Phase 3); null until the first fetch lands. */
    dns: DnsStatus | null;
    /** The authoritative DNS policy store (commit Q). */
    dnsPolicies: DnsPolicyListState | null;
    /** Traffic capture/mirror status (Phase 4, commit V). */
    traffic: TrafficStatus | null;
    /** Security loop status (Phase 5, commit Z); null until the first fetch. */
    security: SecurityStatusResponse | null;
    /** Dashboard announcements visible to the current role (commit AA). */
    announcements: AnnouncementRecord[];
    /** The signed-in user's role; null until the auth check lands. */
    role: UserRole | null;
    /** Office resources derived from open office ports (commit AC);
     *  null until the first fetch lands. */
    officeResources: OfficeResource[] | null;
    liveConnected: boolean;
    /** Most recent scan-merge report (live feed for the Monitoring view). */
    lastScanReport: ScanMergeReport | null;
}

type Listener = (event?: { type: string }) => void;

const TOKEN_KEY = "portwatch.token";
const sessionStore = document.documentElement.hasAttribute("data-desktop") ? sessionStorage : localStorage;

class Store {
    readonly state: AppState = {
        token: sessionStore.getItem(TOKEN_KEY),
        devices: [], groups: [], info: null, watch: null, router: null, audit: [], schedules: [], history: [],
        services: [],
        alerts: [],
        dns: null,
        dnsPolicies: null,
        traffic: null,
        security: null,
        announcements: [],
        role: null,
        officeResources: null,
        liveConnected: false,
        lastScanReport: null,
    };

    private listeners = new Set<Listener>();
    private ws: WebSocket | null = null;
    private wsTimer: ReturnType<typeof setTimeout> | null = null;
    private wsAttempt = 0;
    private renderTimer: ReturnType<typeof setTimeout> | null = null;
    private bootstrapped = false;
    /** True once the live socket dropped; triggers a state pull on the next open. */
    private wsWasDown = false;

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

    async request<T>(path: string, init: { method?: string; body?: unknown; setupKey?: string } = {}): Promise<T> {
        const headers: Record<string, string> = {};
        if (init.setupKey) headers["X-Homelan-Setup"] = init.setupKey;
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

    async login(password: string, setupKey?: string): Promise<void> {
        const session = await this.request<{ token: string }>("/api/v1/login", { method: "POST", body: { password }, setupKey });
        this.state.token = session.token;
        sessionStore.setItem(TOKEN_KEY, session.token);
        this.bootstrapped = false; // fresh session → full load below
    }

    clearSession(): void {
        this.state.token = null;
        sessionStore.removeItem(TOKEN_KEY);
        if (this.wsTimer) {
            clearTimeout(this.wsTimer);
            this.wsTimer = null;
        }
        this.ws?.close(); // onclose sees this.ws === null and stays put
        this.ws = null;
    }

    async logout(): Promise<void> {
        try { await this.request("/api/v1/logout", { method: "POST" }); } catch { /* offline is fine */ }
        this.clearSession();
        toast("Signed out");
    }

    /** Full initial load + live event stream; safe to call repeatedly. */
    async bootstrap(): Promise<void> {
        if (!this.state.token) return;
        this.connectWs();

        const [devices, info, watch, router, audit, schedules, history, services, alerts, dns, dnsPolicies, traffic, security, announcements, officeResources, me] = await Promise.allSettled([
            this.request<{ devices: DeviceRecord[]; groups: DeviceGroup[] }>("/api/v1/devices"),
            this.request<NetworkInfo>("/api/v1/info"),
            this.request<WatchStatus>("/api/v1/watch"),
            this.request<RouterStatus & { config?: unknown }>("/api/v1/router"),
            this.request<{ entries: AuditEntry[] }>("/api/v1/audit?limit=100"),
            this.request<{ schedules: ScheduledAction[] }>("/api/v1/schedules"),
            this.request<{ scans: HistoryScan[] }>("/api/v1/history?limit=30"),
            this.request<{ services: ServiceSeed[] }>("/api/v1/services"),
            this.request<{ alerts: AlertRecord[] }>("/api/v1/alerts"),
            this.request<DnsStatus>("/api/v1/dns"),
            this.request<DnsPolicyListState>("/api/v1/dns/policies"),
            this.request<TrafficStatus>("/api/v1/traffic/status"),
            this.request<SecurityStatusResponse>("/api/v1/security/status"),
            this.request<{ announcements: AnnouncementRecord[] }>("/api/v1/announcements"),
            this.request<{ resources: OfficeResource[] }>("/api/v1/office/resources"),
            this.request<{ authenticated: boolean; username: string | null; role: UserRole | null }>("/api/v1/auth/check"),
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
        assign(services, (v) => { this.state.services = v.services ?? []; });
        assign(alerts, (v) => { this.state.alerts = v.alerts ?? []; });
        assign(dns, (v) => { this.state.dns = v; });
        assign(dnsPolicies, (v) => { this.state.dnsPolicies = v; });
        assign(traffic, (v) => { this.state.traffic = v; });
        assign(security, (v) => { this.state.security = v; });
        assign(announcements, (v) => { this.state.announcements = v.announcements ?? []; });
        assign(officeResources, (v) => { this.state.officeResources = v.resources ?? []; });
        assign(me, (v) => { this.state.role = v.role; });

        this.bootstrapped = true;
        this.notify();
    }

    // ------------------------------------------------------------------ live events

    private connectWs(): void {
        if (this.ws || this.wsTimer || !this.state.token) return;
        const scheme = location.protocol === "https:" ? "wss:" : "ws:";
        const ws = new WebSocket(`${scheme}//${location.host}/api/v1/ws?token=${encodeURIComponent(this.state.token)}`);
        this.ws = ws;

        ws.onopen = () => {
            const reconnected = this.wsWasDown;
            this.wsWasDown = false;
            this.wsAttempt = 0;
            this.state.liveConnected = true;
            this.notify();
            // Broadcasts sent while the socket was down are lost forever —
            // pull a fresh snapshot so the dashboard never stays stale.
            if (reconnected) void this.resyncLiveState();
        };
        ws.onmessage = (event) => this.handleFrame(event);
        ws.onclose = () => {
            if (this.ws !== ws) return; // superseded or signed out — stay down
            this.ws = null;
            this.wsWasDown = true;
            this.state.liveConnected = false;
            this.notify();
            this.scheduleWsReconnect();
        };
        // onerror is always followed by onclose; reconnection lives there.
    }

    /** WebSocket has no auto-reconnect (unlike EventSource): back off and retry. */
    private scheduleWsReconnect(): void {
        if (!this.state.token || this.wsTimer) return;
        const delayMs = Math.min(1_000 * 2 ** this.wsAttempt, 15_000);
        this.wsAttempt += 1;
        this.wsTimer = setTimeout(() => {
            this.wsTimer = null;
            this.connectWs();
        }, delayMs);
    }

    /** Server frames are `{ type, payload }` — the same shape the SSE stream used. */
    private handleFrame(event: MessageEvent): void {
        const frame = JSON.parse(String(event.data)) as { type: string; payload?: unknown };
        switch (frame.type) {
            case "scan":
                this.applyScanReport(frame.payload as ScanMergeReport);
                break;
            case "watch_state":
                this.state.watch = frame.payload as WatchStatus;
                this.notify({ type: "watch_state" });
                break;
            case "router_status":
                this.state.router = frame.payload as RouterStatus;
                this.notify({ type: "router_status" });
                break;
            case "audit": {
                const entry = frame.payload as AuditEntry;
                this.state.audit = [entry, ...this.state.audit].slice(0, 200);
                this.notify({ type: "audit" });
                break;
            }
            case "control": {
                const payload = frame.payload as { ip: string; action: string; ok: boolean };
                if (!payload.ok) toast(`Control failed for ${payload.ip}`, "error");
                // Device rows carry the new internetAccess value after a scan refresh;
                // pull one fresh device list so badges never lag behind control ops.
                void this.refreshDevices();
                this.notify({ type: "control" });
                break;
            }
            case "inventory_changed":
                void this.refreshDevices();
                // Open-port evidence may have moved a device in or out of
                // the office inventory — keep the derived list honest too.
                void this.refreshOfficeResources();
                break;
            case "alert_updated":
                this.upsertAlert(frame.payload as AlertRecord);
                this.notify({ type: "alert_updated" });
                break;
            case "dns_status":
                this.state.dns = frame.payload as DnsStatus;
                this.notify({ type: "dns_status" });
                break;
            case "dns_policies_changed":
                // Policy mutations (and sync runs) broadcast this; pull the
                // fresh store + revision so views never lag behind.
                void this.refreshDnsPolicies();
                break;
            case "announcements_changed":
                // A note was posted or removed; the list is small, refetch.
                void this.refreshAnnouncements();
                break;
        }
    }

    /**
     * Idempotent by id: a re-delivered alert replaces its earlier copy, a
     * new one lands on top. Raised alerts also ride the scan report, so
     * both paths funnel through here and the badge never double-counts.
     */
    private upsertAlert(alert: AlertRecord): void {
        const idx = this.state.alerts.findIndex((a) => a.id === alert.id);
        if (idx >= 0) this.state.alerts[idx] = alert;
        else this.state.alerts = [alert, ...this.state.alerts];
        this.state.alerts = this.state.alerts.slice(0, 200);
    }

    /** Public entry for views acting on an alert (e.g. the dismiss button). */
    applyAlert(alert: AlertRecord): void {
        this.upsertAlert(alert);
        this.notify({ type: "alert_updated" });
    }

    private applyScanReport(report: ScanMergeReport): void {
        // The server already merged this sweep into its registry; the client
        // just re-fetches the device list so badges never lag behind events.
        this.state.lastScanReport = report;
        for (const alert of report.alerts) this.upsertAlert(alert);
        if (report.added.length > 0) toast(`${report.added.length} new device(s) appeared`, "success", 2500);
        if (report.alerts.length > 0) toast(`${report.alerts.length} unknown device(s) need review`, "info", 5000);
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

    /** Pull DNS instance status (config saves/tests change it out-of-band). */
    async refreshDns(): Promise<void> {
        try {
            this.state.dns = await this.request<DnsStatus>("/api/v1/dns");
            this.notify({ type: "dns_status" });
        } catch { /* keep last known status */ }
    }

    /** Pull the policy store + revision + sync state (commit Q). */
    async refreshDnsPolicies(): Promise<void> {
        try {
            this.state.dnsPolicies = await this.request<DnsPolicyListState>("/api/v1/dns/policies");
            this.notify({ type: "dns_policies" });
        } catch { /* keep last known store */ }
    }

    /** Pull traffic capture/mirror status (capture actions change it out-of-band). */
    async refreshTraffic(): Promise<void> {
        try {
            this.state.traffic = await this.request<TrafficStatus>("/api/v1/traffic/status");
            this.notify({ type: "traffic_status" });
        } catch { /* keep last known status */ }
    }

    /** Pull security loop status (manual scans and ticks change it out-of-band). */
    async refreshSecurity(): Promise<void> {
        try {
            this.state.security = await this.request<SecurityStatusResponse>("/api/v1/security/status");
            this.notify({ type: "security_status" });
        } catch { /* keep last known status */ }
    }

    /** Pull the announcement list (posts/removes also ride announcements_changed). */
    async refreshAnnouncements(): Promise<void> {
        try {
            const v = await this.request<{ announcements: AnnouncementRecord[] }>("/api/v1/announcements");
            this.state.announcements = v.announcements ?? [];
            this.notify({ type: "announcements" });
        } catch { /* keep last known list */ }
    }

    /** Pull the derived office inventory (probes and scans change it out-of-band). */
    async refreshOfficeResources(): Promise<void> {
        try {
            const v = await this.request<{ resources: OfficeResource[] }>("/api/v1/office/resources");
            this.state.officeResources = v.resources ?? [];
            this.notify({ type: "office_resources" });
        } catch { /* keep last known list */ }
    }

    /**
     * Runs an office probe (operator/admin — the server enforces the gate
     * regardless). With hosts, those are probed; without, every known
     * device. The probe may persist open-port evidence, so both derived
     * views are re-pulled afterwards; the raw result is returned for the
     * caller's summary.
     */
    async probeOffice(hosts?: string[]): Promise<OfficeProbeResult> {
        const result = await this.request<OfficeProbeResult>("/api/v1/office/probe", {
            method: "POST",
            body: hosts && hosts.length > 0 ? { hosts } : {},
        });
        await Promise.all([this.refreshDevices(), this.refreshOfficeResources()]);
        return result;
    }

    /** Re-pull server-side state after an SSE reconnect (missed broadcasts). */
    private async resyncLiveState(): Promise<void> {
        const [router, watch, dns, dnsPolicies] = await Promise.allSettled([
            this.request<RouterStatus & { config?: unknown }>("/api/v1/router"),
            this.request<WatchStatus>("/api/v1/watch"),
            this.request<DnsStatus>("/api/v1/dns"),
            this.request<DnsPolicyListState>("/api/v1/dns/policies"),
        ]);
        if (router.status === "fulfilled") this.state.router = router.value;
        if (watch.status === "fulfilled") this.state.watch = watch.value;
        if (dns.status === "fulfilled") this.state.dns = dns.value;
        if (dnsPolicies.status === "fulfilled") this.state.dnsPolicies = dnsPolicies.value;
        await this.refreshDevices();
        this.notify({ type: "resync" });
    }
}

export const store = new Store();
