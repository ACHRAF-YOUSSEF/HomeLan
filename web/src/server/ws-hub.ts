import type { ServerWebSocket } from "bun";
import type { ServerEvent } from "../shared/types";

/** Per-connection data attached at upgrade time (see main.ts). */
export interface WsConnectionData {
    sessionHash: string;
    expiresAtMs: number;
}

export type WsHubSocket = ServerWebSocket<WsConnectionData>;

/**
 * Live-update hub over WebSocket (`/api/v1/ws`). Frames are the same
 * `{ type, payload }` JSON the old SSE stream emitted, so every existing
 * event type (scan, watch_state, audit, router_status, control,
 * inventory_changed) carries over unchanged.
 *
 * The dashboard is push-only: clients never send meaningful messages, and
 * logout closes the matching sockets and expired sessions receive no frames.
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

    disconnect(sessionHash: string): void {
        for (const socket of this.sockets) {
            if (socket.data.sessionHash === sessionHash) this.endSession(socket);
        }
    }

    private endSession(socket: WsHubSocket): void {
        this.remove(socket);
        socket.close(1008, "session ended");
    }

    broadcast<T>(type: ServerEvent["type"], payload: T): void {
        const message = JSON.stringify({ type, payload });
        for (const socket of [...this.sockets]) {
            try {
                if (Date.now() >= socket.data.expiresAtMs) this.endSession(socket);
                else socket.send(message);
            } catch {
                // Client vanished mid-write; drop it.
                this.remove(socket);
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
                    if (Date.now() >= socket.data.expiresAtMs) this.endSession(socket);
                    else socket.ping();
                } catch {
                    this.remove(socket);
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
