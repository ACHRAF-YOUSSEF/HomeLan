import "./styles.css";
import { store } from "./store";
import { iconSvg, toast } from "./ui";
import type { ViewModule } from "./view-types";

// Only the shell's own icons are imported here; each view imports its own.
import { ShieldCheck, Waypoints } from "lucide";

const VIEWS: Record<string, ViewModule> = {};
const desktopLogin = document.querySelector<HTMLTemplateElement>("#desktop-login");
if (desktopLogin && /^#setup=[a-f0-9]{64}$/.test(location.hash)) {
    sessionStorage.setItem("homelan.setup", location.hash.slice(7));
    history.replaceState(null, "", location.pathname);
}

async function registerViews(): Promise<void> {
    const [overview, devices, scanner, ports, management, bandwidth, topology, monitoring, history, router, dns, dnsPolicies, traffic, security, office, audit] =
        await Promise.all([
            import("./views/overview"), import("./views/devices"), import("./views/scanner"),
            import("./views/ports"), import("./views/management"), import("./views/bandwidth"),
            import("./views/topology"), import("./views/monitoring"), import("./views/history"),
            import("./views/router"), import("./views/dns"), import("./views/dns-policies"),
            import("./views/traffic"), import("./views/security"), import("./views/office"), import("./views/audit"),
        ]);
    for (const mod of [overview.default, devices.default, scanner.default, ports.default, management.default, bandwidth.default, topology.default, monitoring.default, history.default, router.default, dns.default, dnsPolicies.default, traffic.default, security.default, office.default, audit.default]) {
        VIEWS[mod.id] = mod;
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function currentViewId(): string {
    const hash = location.hash.replace(/^#\/?/, "");
    return VIEWS[hash]?.id ?? "overview";
}

function renderApp(root: HTMLElement): void {
    const state = store.state;
    const viewId = currentViewId();
    const module = VIEWS[viewId];
    if (!module) { location.hash = "#/overview"; return; }

    root.innerHTML = `
        <div class="shell">
            ${renderSidebar(viewId)}
            <div class="main">
                <header class="topbar">
                    <button class="btn btn-ghost menu-btn" data-act="menu" aria-label="Toggle navigation">${iconSvg(Waypoints, "", 18)}</button>
                    <h2>${module.title}</h2>
                    <span class="live-dot ${state.liveConnected ? "on" : ""}" title="${state.liveConnected ? "Live updates connected" : "Offline"}"></span>
                    <button class="btn btn-sm btn-ghost" data-act="logout">Sign out</button>
                </header>
                <section class="view">${module.render(state)}</section>
            </div>
        </div>`;

    module.bind?.(root);
}

function renderSidebar(activeId: string): string {
    // Two badge counts, split honestly by kind (alert model v2): unknown
    // devices badge the Devices entry, detector suspicions badge Security.
    // Before model v2 one counter served both, which mislabeled security
    // findings as "unknown device(s)" — the split keeps each badge's title
    // telling the truth.
    const openUnknown = store.state.alerts.filter((a) => a.status === "open" && a.kind === "unknown_device").length;
    const openSuspicions = store.state.alerts.filter((a) => a.status === "open" && a.kind !== "unknown_device").length;
    const items = Object.values(VIEWS)
        .map((v) => {
            const badge =
                v.id === "devices" && openUnknown > 0
                    ? `<span class="nav-badge" title="${openUnknown} unknown device(s) need review">${openUnknown > 9 ? "9+" : String(openUnknown)}</span>`
                    : v.id === "security" && openSuspicions > 0
                      ? `<span class="nav-badge" title="${openSuspicions} open suspicion alert(s)">${openSuspicions > 9 ? "9+" : String(openSuspicions)}</span>`
                      : "";
            return `<a class="nav-item ${v.id === activeId ? "active" : ""}" href="#/${v.id}">${iconSvg(v.icon)}<span>${v.title}</span>${badge}</a>`;
        })
        .join("");
    const watch = store.state.watch;
    return `
        <aside class="sidebar">
            <div class="brand">
                <span class="logo">${iconSvg(ShieldCheck, "", 26)}</span>
                <div><h1>${desktopLogin ? "Homelan" : "PortWatch"}</h1><small>network administration</small></div>
            </div>
            ${items}
            <div class="sidebar-footer">
                ${watch?.phase === "running" ? `<span class="badge online">monitoring ${escSub(watch.subnet ?? "")}</span>` : `<span class="badge">monitoring off</span>`}
            </div>
        </aside>`;
}

function escSub(text: string): string {
    return text.length > 14 ? `${text.slice(0, 13)}…` : text;
}

function renderLogin(root: HTMLElement): void {
    const setupKey = desktopLogin ? sessionStorage.getItem("homelan.setup") : null;
    root.innerHTML = desktopLogin?.innerHTML ?? `
        <div class="login-wrap">
            <form class="login-card" data-act="login-form">
                <h1>${iconSvg(ShieldCheck, "", 24)} PortWatch</h1>
                <p>Sign in with the admin password to manage your network.</p>
                <div class="field">
                    <label for="password">Admin password</label>
                    <input id="password" class="input" type="password" autocomplete="current-password" autofocus />
                </div>
                <button class="btn btn-primary" type="submit" style="width:100%">Sign in</button>
            </form>
        </div>`;

    if (desktopLogin) {
        root.querySelectorAll<HTMLElement>("[data-setup]").forEach(el => el.hidden = !setupKey);
        root.querySelectorAll<HTMLElement>("[data-returning]").forEach(el => el.hidden = !!setupKey);
        const input = root.querySelector<HTMLInputElement>("#password")!;
        input.autocomplete = setupKey ? "new-password" : "current-password";
        if (setupKey) input.minLength = 10;
        root.querySelector<HTMLInputElement>("#confirm")!.disabled = !setupKey;
        root.querySelector("[data-show]")!.addEventListener("click", (event) => {
            const toggle = event.currentTarget as HTMLButtonElement;
            const show = input.type === "password";
            input.type = show ? "text" : "password";
            toggle.setAttribute("aria-pressed", String(show));
            toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
            toggle.textContent = show ? "Hide" : "Show";
        });
        input.focus();
    }
    root.querySelector<HTMLFormElement>('[data-act="login-form"]')?.addEventListener("submit", async (event) => {
        event.preventDefault();
        const password = String(root.querySelector<HTMLInputElement>("#password")?.value ?? "");
        const button = root.querySelector<HTMLButtonElement>('button[type="submit"]')!;
        const message = root.querySelector<HTMLElement>("[role=alert]");
        button.disabled = true;
        try {
            if (setupKey && password !== root.querySelector<HTMLInputElement>("#confirm")?.value) {
                throw new Error("The passwords don’t match.");
            }
            await store.login(password, setupKey ?? undefined);
            if (desktopLogin) sessionStorage.removeItem("homelan.setup");
            toast("Signed in");
            await boot();
        } catch (error) {
            if (message) message.textContent = (error as Error).message;
            else toast((error as Error).message, "error", 6000);
        } finally {
            button.disabled = false;
        }
    });
}

// ---------------------------------------------------------------------------
// Boot + global actions
// ---------------------------------------------------------------------------

let renderRoot: HTMLElement;

async function boot(): Promise<void> {
    if (store.state.token) {
        try { await store.bootstrap(); } catch (error) { toast((error as Error).message, "error"); }
    }
    render();
}

function render(): void {
    if (!store.state.token) { renderLogin(renderRoot); return; }
    renderApp(renderRoot);
}

document.addEventListener("click", (event) => {
    const target = event.target as HTMLElement | null;
    const action = target?.closest<HTMLElement>("[data-act]")?.dataset.act;
    if (!action) return;

    if (action === "logout") void store.logout().then(() => render());
    else if (action === "menu") document.querySelector(".sidebar")?.classList.toggle("open");
});

// Close mobile drawer on navigation.
window.addEventListener("hashchange", () => {
    document.querySelector(".sidebar")?.classList.remove("open");
    render();
});

store.subscribe(() => {
    // Skip live re-renders while the user is typing into a form field.
    const active = document.activeElement;
    if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT")) return;
    render();
});

renderRoot = document.getElementById("root") as HTMLElement;
await registerViews();
await boot();
