// Shared types for the Aegis web security grader.

export type CheckStatus = "pass" | "warn" | "fail" | "info";

export interface CheckResult {
  id: string;
  name: string;
  status: CheckStatus;
  /** What we actually observed (e.g. the header value). */
  observed?: string;
  /** Plain explanation of what this means and why it matters. */
  detail: string;
  /** How to fix it, when applicable. */
  remediation?: string;
  /** Points this check can contribute to the score. `info` checks use 0. */
  weight: number;
  /** Points actually earned (0..weight). */
  earned: number;
}

export interface CategoryResult {
  id: string;
  title: string;
  checks: CheckResult[];
  /** Sum of weights of scored checks in this category. */
  max: number;
  /** Sum of earned points in this category. */
  earned: number;
}

export interface TlsInfo {
  ok: boolean;
  protocol: string | null;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysToExpiry: number | null;
  authorized: boolean;
  authorizationError: string | null;
}

export interface IpReputation {
  /** false when no ABUSEIPDB_API_KEY is configured. */
  enabled: boolean;
  ip?: string | null;
  isPublic?: boolean | null;
  isWhitelisted?: boolean | null;
  /** 0..100 abuse-confidence score from AbuseIPDB. */
  abuseConfidenceScore?: number;
  countryCode?: string | null;
  domain?: string | null;
  totalReports?: number;
  lastReportedAt?: string | null;
  error?: string;
}

export interface ScanResult {
  url: string;
  finalUrl: string;
  scannedAt: string;
  reachable: boolean;
  error?: string;
  statusCode?: number;
  redirected?: boolean;
  /** null when the http->https check could not be performed. */
  httpToHttpsRedirect?: boolean | null;
  /** 0..100, null when the target was unreachable. */
  score: number | null;
  /** A+, A, B, C, D, F, or "N/A" when unreachable. */
  grade: string;
  categories: CategoryResult[];
  meta: {
    server?: string;
    poweredBy?: string;
    durationMs: number;
    tls?: TlsInfo | null;
    reputation?: IpReputation | null;
  };
}

// ---- AI client report ----

export interface RemediationItem {
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  why: string;
  fix: string;
}

export interface ClientReport {
  enabled: boolean;
  executiveSummary?: string;
  priorities?: RemediationItem[];
  error?: string;
}
