import type { ServerEvent } from "../shared/types";

/**
 * Minimal server-sent-events hub. Clients subscribe to `GET /api/events` and
 * receive JSON payloads tagged with an event name; the frontend store turns
 * them into live dashboard updates.
 */
export class EventHub {
  private readonly encoder = new TextEncoder();
  private clients = new Map<number, ReadableStreamDefaultController<Uint8Array>>();
  private nextClientId = 1;
  private heartbeat: ReturnType<typeof setInterval> | null = null;

  /** Opens an SSE stream and registers it for broadcasts. */
  subscribe(): Response {
    const clientId = this.nextClientId++;

    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.clients.set(clientId, controller);
        // Tell browsers not to hammer us with reconnects on transient errors.
        controller.enqueue(this.encoder.encode("retry: 5000\n\n"));
        this.ensureHeartbeat();
      },
      cancel: () => {
        this.clients.delete(clientId);
        if (this.clients.size === 0) this.clearHeartbeat();
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no", // disable proxy buffering if ever proxied
      },
    });
  }

  broadcast<T>(type: ServerEvent["type"], payload: T): void {
    const message = this.encode(type, payload);
    for (const [clientId, controller] of [...this.clients]) {
      try {
        controller.enqueue(message);
      } catch {
        // Client vanished mid-write; drop it.
        this.clients.delete(clientId);
      }
    }
  }

  stop(): void {
    this.clearHeartbeat();
    for (const controller of this.clients.values()) {
      try {
        controller.close();
      } catch {
        /* already gone */
      }
    }
    this.clients.clear();
  }

  get clientCount(): number {
    return this.clients.size;
  }

  private encode(type: string, payload: unknown): Uint8Array {
    const event: ServerEvent | { type: string; payload: unknown } = { type, payload };
    return this.encoder.encode(`event: ${type}\ndata: ${JSON.stringify(event)}\n\n`);
  }

  private ensureHeartbeat(): void {
    if (this.heartbeat) return;
    // Must stay below Bun's default 10s server idle timeout, otherwise the
    // stream is killed between pings and every broadcast in the gap is lost.
    this.heartbeat = setInterval(() => {
      // Comment lines keep proxies/tunnels from timing the connection out.
      const ping = new Uint8Array(this.encoder.encode(": ping\n\n"));
      for (const [clientId, controller] of [...this.clients]) {
        try {
          controller.enqueue(ping);
        } catch {
          this.clients.delete(clientId);
        }
      }
    }, 5_000);
  }

  private clearHeartbeat(): void {
    if (this.heartbeat) {
      clearInterval(this.heartbeat);
      this.heartbeat = null;
    }
  }
}