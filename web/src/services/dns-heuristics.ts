import type { DnsHeuristicRow } from "../db/repos";

/**
 * DNS anomaly heuristics for the security loop (commit Y, audit §14 /
 * §19.5): query volume, NXDOMAIN rate, and a DNS-tunneling indicator,
 * evaluated over the dns_queries mirror window.
 *
 * The audit's honesty invariants (§14.8) travel with the code:
 *  * every finding is a heuristic suspicion carrying a confidence label —
 *    none of these can ever be stored without one;
 *  * the detail wording says what the numbers do NOT prove: update storms
 *    and misconfigured devices look exactly like volume spikes, DGA and
 *    captive-portal probes look exactly like NXDOMAIN runs, and cache
 *    busters look exactly like odd subdomains. None of this is evidence of
 *    an attack;
 *  * thresholds are conservative on purpose. A home LAN full of smart TVs
 *    must not generate a wall of alerts.
 *
 * These functions are pure: rows in (already windowed by the caller),
 * findings out. The loop owns the window query and the alert raising.
 */

export type DnsHeuristicName = "volume" | "nxdomain_rate" | "tunneling";

export interface DnsHeuristicFinding {
  heuristic: DnsHeuristicName;
  clientIp: string;
  /** The client's mirror snapshot link, for the alert's device attribution. */
  clientDeviceId: string | null;
  clientName: string | null;
  /** Heuristic findings always carry confidence (audit §14.8). */
  confidence: "low" | "medium";
  /** One human sentence for the alert message. */
  summary: string;
  /** The numbers behind the call, plus the suspicion wording. */
  detail: string;
  /** Structured proof the detector saw (becomes evidence_json). */
  evidence: Record<string, unknown>;
}

export interface DnsHeuristicOptions {
  /** Queries from one client at/above this count trip the volume heuristic. */
  volumeThreshold?: number;
  /** NXDOMAIN-rate heuristic: minimum queries before the rate counts. */
  nxdomainMinQueries?: number;
  /** NXDOMAIN-rate heuristic: the fraction that must be NXDOMAIN. */
  nxdomainRate?: number;
  /** Tunneling heuristic: queries to one 2-label suffix before it counts. */
  tunnelingMinQueries?: number;
  /** Tunneling heuristic: leftmost-label length that counts as "long". */
  tunnelingLongLabelChars?: number;
  /** Tunneling heuristic: fraction of the suffix's queries with long labels. */
  tunnelingLongLabelShare?: number;
  /** Tunneling heuristic: mean Shannon entropy (bits/char) of long labels. */
  tunnelingMinEntropy?: number;
}

/**
 * Threshold defaults, chosen to stay quiet on a healthy home LAN:
 *  * volume: 600 queries per window — a sustained ~0.7 q/s, far above any
 *    normal client but below what a determined tunnel produces;
 *  * NXDOMAIN: ≥ 40 queries and ≥ 50% failing — DGA-shaped, but also what
 *    a mistyped resolver config or a captive portal looks like;
 *  * tunneling: ≥ 25 queries concentrated under one 2-label suffix, ≥ 80%
 *    of them with leftmost labels ≥ 24 chars whose mean entropy ≥ 3.5
 *    bits/char. 3.5 sits between pure digits (~3.32, tracking IDs) and
 *    random tokens (hex ~4.0, base32 ~5.0), so numeric identifiers and
 *    English-ish strings do not trip it while random subdomains do.
 * The tunneling composite earns "medium" confidence (several corroborating
 * indicators); the two single-signal heuristics stay "low".
 */
const DEFAULTS: Required<DnsHeuristicOptions> = {
  volumeThreshold: 600,
  nxdomainMinQueries: 40,
  nxdomainRate: 0.5,
  tunnelingMinQueries: 25,
  tunnelingLongLabelChars: 24,
  tunnelingLongLabelShare: 0.8,
  tunnelingMinEntropy: 3.5,
};

/**
 * Shannon entropy of a string's character distribution, in bits per char.
 * Uniform random base32 ≈ 5.0, hex ≈ 4.0, digits ≈ 3.32, English words
 * ≈ 2.5, a single repeated character = 0. Exported for tests.
 */
export function shannonEntropy(label: string): number {
  if (label.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of label) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / label.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Lowercases and strips a trailing dot; the mirror stores names as the DNS
 *  instance reported them, and the heuristic must not depend on that. */
function normalizeDomain(domain: string): string {
  return domain.toLowerCase().replace(/\.$/, "");
}

/** The 2-label suffix (a registrable-domain proxy) of a normalized domain,
 *  or null when it has fewer than two labels (single-label names carry no
 *  tunneling signal). */
function domainSuffix(domain: string): string | null {
  const labels = domain.split(".");
  if (labels.length < 2) return null;
  return labels.slice(-2).join(".");
}

function clientLabel(clientIp: string, clientName: string | null): string {
  return clientName ? `${clientName} (${clientIp})` : clientIp;
}

/**
 * Evaluates the three heuristics over one window of query rows. The caller
 * supplies exactly the rows inside the window (the repo's `windowRows`);
 * this function never re-filters by time. Findings come out grouped per
 * client IP: DHCP churn mid-window reports the IP as one client, because
 * the alert is about the traffic, not about the row snapshot.
 */
export function evaluateDnsHeuristics(
  rows: DnsHeuristicRow[],
  options: DnsHeuristicOptions = {},
): DnsHeuristicFinding[] {
  const o = { ...DEFAULTS, ...options };

  const byClient = new Map<string, DnsHeuristicRow[]>();
  for (const row of rows) {
    const group = byClient.get(row.clientIp);
    if (group) group.push(row);
    else byClient.set(row.clientIp, [row]);
  }

  const findings: DnsHeuristicFinding[] = [];
  for (const [clientIp, queries] of byClient) {
    const count = queries.length;
    const clientName = queries.find((q) => q.clientName !== null)?.clientName ?? null;
    const clientDeviceId = queries.find((q) => q.clientDeviceId !== null)?.clientDeviceId ?? null;
    const label = clientLabel(clientIp, clientName);

    // 1. Volume — the weakest signal; update storms live here too.
    if (count >= o.volumeThreshold) {
      findings.push({
        heuristic: "volume",
        clientIp,
        clientDeviceId,
        clientName,
        confidence: "low",
        summary: `sustained high DNS query volume from ${label}`,
        detail: `${count} queries from ${clientIp} in the evaluation window — a heuristic indicator, not proof of anything: update storms, misconfigured devices and busy apps look exactly like this`,
        evidence: {
          heuristic: "volume",
          client_ip: clientIp,
          queries: count,
          threshold: o.volumeThreshold,
        },
      });
    }

    // 2. NXDOMAIN rate — DGA-shaped, but misconfigurations live here too.
    const nxdomain = queries.filter((q) => q.responseStatus === "NXDOMAIN").length;
    if (count >= o.nxdomainMinQueries && nxdomain / count >= o.nxdomainRate) {
      findings.push({
        heuristic: "nxdomain_rate",
        clientIp,
        clientDeviceId,
        clientName,
        confidence: "low",
        summary: `elevated NXDOMAIN rate from ${label}`,
        detail: `${nxdomain} of ${count} queries (${Math.round((nxdomain / count) * 100)}%) failed to resolve in the evaluation window — a heuristic indicator, not proof: domain-generation algorithms, mistyped resolver configs and captive-portal probes all look like this`,
        evidence: {
          heuristic: "nxdomain_rate",
          client_ip: clientIp,
          queries: count,
          nxdomain,
          rate: Math.round((nxdomain / count) * 1000) / 1000,
          min_queries: o.nxdomainMinQueries,
        },
      });
    }

    // 3. Tunneling indicator — the composite; see DEFAULTS for the shape.
    const tunnel = evaluateTunneling(queries, clientIp, clientName, clientDeviceId, o);
    if (tunnel) findings.push(tunnel);
  }
  return findings;
}

/**
 * The tunneling indicator for one client: a tunnel concentrates its queries
 * under one attacker-controlled domain (long random subdomains of the same
 * parent), while DGA malware scatters across random domains (and DGA's own
 * signal is the NXDOMAIN rate, checked above). Returns null unless the
 * largest suffix group clears every threshold.
 */
function evaluateTunneling(
  queries: DnsHeuristicRow[],
  clientIp: string,
  clientName: string | null,
  clientDeviceId: string | null,
  o: Required<DnsHeuristicOptions>,
): DnsHeuristicFinding | null {
  const bySuffix = new Map<string, DnsHeuristicRow[]>();
  for (const q of queries) {
    const suffix = domainSuffix(normalizeDomain(q.domain));
    if (!suffix) continue;
    const group = bySuffix.get(suffix);
    if (group) group.push(q);
    else bySuffix.set(suffix, [q]);
  }

  let best: { suffix: string; group: DnsHeuristicRow[] } | null = null;
  for (const [suffix, group] of bySuffix) {
    if (group.length < o.tunnelingMinQueries) continue;
    if (!best || group.length > best.group.length) best = { suffix, group };
  }
  if (!best) return null;

  const entropies: number[] = [];
  for (const q of best.group) {
    const leftmost = normalizeDomain(q.domain).split(".")[0];
    if (leftmost.length >= o.tunnelingLongLabelChars) entropies.push(shannonEntropy(leftmost));
  }
  const share = entropies.length / best.group.length;
  if (share < o.tunnelingLongLabelShare) return null;
  const meanEntropy = entropies.reduce((sum, value) => sum + value, 0) / entropies.length;
  if (meanEntropy < o.tunnelingMinEntropy) return null;

  return {
    heuristic: "tunneling",
    clientIp,
    clientDeviceId,
    clientName,
    confidence: "medium",
    summary: `possible DNS tunneling from ${clientLabel(clientIp, clientName)} toward ${best.suffix}`,
    detail: `${best.group.length} queries to ${best.suffix}, ${Math.round(share * 100)}% carrying leftmost labels of ≥ ${o.tunnelingLongLabelChars} chars with mean entropy ${meanEntropy.toFixed(2)} bits/char — a heuristic indicator, not proof: this is the shape DNS tunnelling tools produce, but caching quirks and unusual services can resemble it`,
    evidence: {
      heuristic: "tunneling",
      client_ip: clientIp,
      suffix: best.suffix,
      queries: best.group.length,
      long_label_share: Math.round(share * 1000) / 1000,
      mean_entropy: Math.round(meanEntropy * 100) / 100,
      long_label_chars: o.tunnelingLongLabelChars,
      min_queries: o.tunnelingMinQueries,
    },
  };
}