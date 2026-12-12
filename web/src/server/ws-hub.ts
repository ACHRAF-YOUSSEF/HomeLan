import type { ServerWebSocket } from "bun";
import type { ServerEvent } from "../shared/types";

/** Per-connection data attached at upgrade time (see main.ts). */
export interface WsConnectionData {
    username: string;
}

export type WsHubSocket = ServerWebSocket<WsConnectionData>;

/**
 * Live-update hub over WebSocket (`/api/v1/ws`). Frames are the same
 * `{ type, payload }` JSON the old SSE stream emitted, so every existing
 * event type (scan, watch_state, audit, router_status, control,
 * inventory_changed) carries over unchanged.
 *
 * The dashboard is push-only: clients never send meaningful messages, and
 * authorization happened at handshake time (valid session token), exactly
 * like the SSE endpoint it replaces.
 */
export class WsHub {
    private readonly sockets = new Set<WsHubSocket>();
    private heartbeat: ReturnType<typeof setInterval> | null = null;

    /** Registers an upgraded socket for broadcasts. */
    add(socket: WsHubSocket): void {
        this.sockets.add(socket);
        this.ensureHeartbeat();
    }

    remove(socket: WsHubSocket): void {
        this.sockets.delete(socket);
        if (this.sockets.size === 0) this.clearHeartbeat();
    }

    broadcast<T>(type: ServerEvent["type"], payload: T): void {
        const message = JSON.stringify({ type, payload });
        for (const socket of [...this.sockets]) {
            try {
                socket.send(message);
            } catch {
                // Client vanished mid-write; drop it.
                this.sockets.delete(socket);
            }
        }
    }

    get clientCount(): number {
        return this.sockets.size;
    }

    /** Graceful shutdown: tell every client we're going away. */
    stop(): void {
        this.clearHeartbeat();
        for (const socket of [...this.sockets]) {
            try {
                socket.close(1001, "server shutting down");
            } catch {
                /* already gone */
            }
        }
        this.sockets.clear();
    }

    private ensureHeartbeat(): void {
        if (this.heartbeat) return;
        // WebSocket-level pings keep intermediaries (nginx, tunnels) from
        // dropping idle sockets; browsers answer pongs automatically.
        this.heartbeat = setInterval(() => {
            for (const socket of [...this.sockets]) {
                try {
                    socket.ping();
                } catch {
                    this.sockets.delete(socket);
                }
            }
        }, 30_000);
    }

    private clearHeartbeat(): void {
        if (this.heartbeat) {
            clearInterval(this.heartbeat);
            this.heartbeat = null;
        }
    }
}