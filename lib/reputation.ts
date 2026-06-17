import { lookup } from "node:dns/promises";
import type { IpReputation } from "./types";

// AbuseIPDB free tier: 1,000 checks/day. Get a key at https://www.abuseipdb.com/account/api.
const ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check";
const MAX_AGE_DAYS = 90;

/**
 * Resolves the scanned host to an IP and queries AbuseIPDB for its
 * abuse-confidence score. Passive: this only reads a public reputation
 * database, it does not touch the target.
 *
 * Returns `{ enabled: false }` when no API key is configured, so the rest of
 * the scan still works. Private/unresolvable IPs are reported, not scored.
 */
export async function checkIpReputation(host: string): Promise<IpReputation> {
  if (!process.env.ABUSEIPDB_API_KEY) {
    return { enabled: false };
  }

  let ip: string;
  try {
    ({ address: ip } = await lookup(host));
  } catch {
    return { enabled: true, error: `Could not resolve ${host} to an IP address.` };
  }

  try {
    const url = `${ABUSEIPDB_ENDPOINT}?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=${MAX_AGE_DAYS}`;
    const res = await fetch(url, {
      method: "GET",
      headers: {
        Key: process.env.ABUSEIPDB_API_KEY,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(8_000),
    });

    if (!res.ok) {
      return { enabled: true, ip, error: `AbuseIPDB returned HTTP ${res.status}.` };
    }

    const body = (await res.json()) as {
      data?: {
        ipAddress?: string;
        isPublic?: boolean;
        isWhitelisted?: boolean | null;
        abuseConfidenceScore?: number;
        countryCode?: string | null;
        domain?: string | null;
        totalReports?: number;
        lastReportedAt?: string | null;
      };
    };
    const data = body.data ?? {};

    return {
      enabled: true,
      ip: data.ipAddress ?? ip,
      isPublic: data.isPublic ?? null,
      isWhitelisted: data.isWhitelisted ?? null,
      abuseConfidenceScore: data.abuseConfidenceScore ?? 0,
      countryCode: data.countryCode ?? null,
      domain: data.domain ?? null,
      totalReports: data.totalReports ?? 0,
      lastReportedAt: data.lastReportedAt ?? null,
    };
  } catch (err) {
    return {
      enabled: true,
      ip,
      error: err instanceof Error ? err.message : "AbuseIPDB lookup failed.",
    };
  }
}
