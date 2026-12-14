import type { ApiErrorCode } from "../../shared/types";
import { RouterError } from "../../router-integrations/types";
import { DnsError } from "../../dns-integrations/types";
import { ZKTecoError } from "../../zkteco-integrations/types";
import { EngineError } from "../../services/engine-client";

/** Well-formed JSON response with the right status. */
export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

/** Error body shape consumed by the frontend store. */
export interface ApiErrorBody {
  error: { code: ApiErrorCode; message: string };
}

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: ApiErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export function badRequest(message: string): never {
  throw new HttpError(400, "bad_request", message);
}

/** Maps any thrown error onto an API response; unknown faults become 500s. */
export function toErrorResponse(error: unknown): Response {
  if (error instanceof HttpError) {
    return jsonResponse({ error: { code: error.code, message: error.message } }, error.status);
  }
  if (error instanceof RouterError) {
    const status =
      error.code === "unauthorized" ? 401
      : error.code === "unsupported_operation" ? 501
      : error.code === "unreachable" ? 502
      : 500;
    return jsonResponse({ error: { code: mapRouterCode(error.code), message: error.message } }, status);
  }
  if (error instanceof DnsError) {
    // Same honest mapping as the router: auth gaps stay distinct from
    // dashboard session expiry, absent capabilities are 501s, and an
    // unreachable instance is a 502 — never a simulated success.
    const status =
      error.code === "unauthorized" ? 401
      : error.code === "unsupported_operation" ? 501
      : error.code === "unreachable" ? 502
      : 500;
    const code: ApiErrorCode =
      error.code === "unauthorized" ? "dns_auth_required"
      : error.code === "unsupported_operation" ? "unsupported_operation"
      : error.code === "unreachable" ? "dns_unreachable"
      : "internal";
    return jsonResponse({ error: { code, message: error.message } }, status);
  }
  if (error instanceof ZKTecoError) {
    // Same discipline as the router/DNS providers: a terminal credential
    // gap is distinct from dashboard session expiry, an absent capability
    // is a 501 that names the gap, and an unreachable terminal is a 502.
    const status =
      error.code === "unauthorized" ? 401
      : error.code === "unsupported_operation" ? 501
      : error.code === "unreachable" ? 502
      : 500;
    const code: ApiErrorCode =
      error.code === "unauthorized" ? "zkteco_auth_required"
      : error.code === "unsupported_operation" ? "unsupported_operation"
      : error.code === "unreachable" ? "zkteco_unreachable"
      : "internal";
    return jsonResponse({ error: { code, message: error.message } }, status);
  }
  if (error instanceof EngineError) {
    // Engine-side validation failures are client errors end to end — the
    // dashboard passes them through as 400s.
    if (error.kind === "http" && error.status !== undefined && error.status >= 400 && error.status < 500 && error.status !== 401) {
      return jsonResponse({ error: { code: "bad_request", message: `engine: ${error.message}` } }, 400);
    }
    // Unconfigured / unreachable / rejected token / malformed / 5xx: the
    // scanning backend is simply not there right now.
    const message =
      error.kind === "unconfigured"
        ? error.message
        : error.status === 401
          ? "engine rejected the dashboard token — check HOMELAN_ENGINE_TOKEN"
          : `engine failure: ${error.message}`;
    return jsonResponse({ error: { code: "engine_unreachable", message } }, 503);
  }
  console.error("[api] unhandled error:", error);
  return jsonResponse({ error: { code: "internal", message: "Internal server error" } }, 500);
}

function mapRouterCode(code: RouterError["code"]): ApiErrorCode {
  switch (code) {
    case "unsupported_operation":
      return "unsupported_operation";
    default:
      // Router-side auth gaps get their own code so the frontend can tell
      // them apart from dashboard session expiry (which clears the token).
      return code === "unauthorized" ? "router_auth_required" : code === "unreachable" ? "router_unreachable" : "internal";
  }
}

// ---------------------------------------------------------------------------
// Input validation — every request field passes through these helpers, and no
// value ever reaches Bun.spawn without going through the argv array of the
// Rust CLI (which re-validates subnets/ports itself as defence in depth).
// ---------------------------------------------------------------------------

const CIDR_RE = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;

/** Validates a user-supplied subnet string; returns the normalised value. */
export function validatedSubnet(value: unknown): string {
  if (typeof value !== "string" || !CIDR_RE.test(value.trim())) {
    badRequest("subnet must be IPv4 CIDR notation, e.g. 192.168.1.0/24");
  }
  return value.trim();
}

/** Validates a comma-separated port list into at most 64 unique ports. */
export function validatedPortList(value: unknown): number[] {
  if (typeof value !== "string" || value.trim() === "") badRequest("ports must be a non-empty comma-separated list");
  const ports = new Set<number>();
  for (const token of value.split(",")) {
    const trimmed = token.trim();
    if (!/^\d{1,5}$/.test(trimmed)) badRequest(`invalid port '${trimmed}'`);
    const port = Number(trimmed);
    if (port < 1 || port > 65_535) badRequest(`port ${port} out of range 1-65535`);
    ports.add(port);
    if (ports.size > 64) badRequest("at most 64 ports per scan");
  }
  return [...ports];
}

/** Validates a timeout in seconds against the CLI's own accepted range. */
export function validatedTimeout(value: unknown, fallback = 1): number {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value)) badRequest("timeout must be a number");
  if (value < 0.05 || value > 60) badRequest("timeout must be between 0.05 and 60 seconds");
  return value;
}

export function validatedInterval(value: unknown, fallback = 30): number {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value)) badRequest("interval must be a number");
  if (value < 0.5 || value > 3_600) badRequest("interval must be between 0.5 and 3600 seconds");
  return value;
}

/** Validates a host argument: IP address or a DNS-safe hostname (no shell metachars). */
export function validatedHost(value: unknown): string {
  if (typeof value !== "string" || value.trim() === "") badRequest("host is required");
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9._:-]+$/.test(trimmed)) badRequest("host contains unsupported characters");
  return trimmed;
}

/** Parses a request body as JSON, rejecting non-JSON with 400. */
export async function parseBody(request: Request): Promise<Record<string, unknown>> {
  let parsed: unknown;
  try {
    parsed = await request.json();
  } catch {
    badRequest("request body must be valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    badRequest("request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

/** Extracts a required non-empty string field with a friendly error. */
export function requireString(body: Record<string, unknown>, field: string): string {
  const value = body[field];
  if (typeof value !== "string" || value.trim() === "") badRequest(`missing or invalid '${field}'`);
  return value;
}

/** Extracts an optional numeric path parameter, validating it as IPv4. */
export function requireIpParam(id: string): string {
  let address: string;
  try {
    address = decodeURIComponent(id);
  } catch {
    badRequest("invalid device address encoding");
  }
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(address)) badRequest(`'${id}' is not a valid device id (IPv4)`);
  const parts = address.split(".").map(Number);
  if (parts.some((p) => p > 255)) badRequest(`'${id}' is not a valid IPv4 address`);
  return address;
}
