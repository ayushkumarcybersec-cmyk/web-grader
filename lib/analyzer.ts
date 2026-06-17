import { inspectTls } from "./tls";
import { checkIpReputation } from "./reputation";
import type {
  CategoryResult,
  CheckResult,
  CheckStatus,
  IpReputation,
  ScanResult,
} from "./types";

const USER_AGENT =
  "Aegis-Security-Grader/1.0 (+passive posture assessment; authorized use only)";
const FETCH_TIMEOUT_MS = 12_000;

/** Points awarded for a given status. `info` checks carry no weight. */
function earn(status: CheckStatus, weight: number): number {
  if (status === "pass") return weight;
  if (status === "warn") return weight * 0.5;
  return 0; // fail / info
}

function check(
  id: string,
  name: string,
  status: CheckStatus,
  weight: number,
  detail: string,
  observed?: string,
  remediation?: string,
): CheckResult {
  return { id, name, status, weight, earned: earn(status, weight), detail, observed, remediation };
}

function toCategory(id: string, title: string, checks: CheckResult[]): CategoryResult {
  const scored = checks.filter((c) => c.weight > 0);
  return {
    id,
    title,
    checks,
    max: scored.reduce((s, c) => s + c.weight, 0),
    earned: scored.reduce((s, c) => s + c.earned, 0),
  };
}

function gradeFromScore(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

interface NormalizedUrl {
  href: string;
  host: string;
  origin: string;
  schemeProvided: boolean;
}

function normalizeUrl(input: string): NormalizedUrl {
  const trimmed = input.trim();
  const schemeProvided = /^https?:\/\//i.test(trimmed);
  const candidate = schemeProvided ? trimmed : `https://${trimmed}`;
  const u = new URL(candidate); // throws on garbage — caller handles
  if (!u.hostname) throw new Error("No hostname in URL");
  return { href: u.href, host: u.hostname, origin: u.origin, schemeProvided };
}

interface FetchOutcome {
  response: Response;
  finalUrl: string;
}

async function fetchTarget(url: string): Promise<FetchOutcome> {
  const response = await fetch(url, {
    method: "GET",
    redirect: "follow",
    headers: { "User-Agent": USER_AGENT, Accept: "*/*" },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  // Drain the body so the socket can be reused/closed; we only need headers.
  await response.arrayBuffer().catch(() => undefined);
  return { response, finalUrl: response.url || url };
}

/** Best-effort check of whether plain http redirects to https. */
async function checkHttpToHttps(host: string): Promise<boolean | null> {
  try {
    const res = await fetch(`http://${host}/`, {
      method: "HEAD",
      redirect: "manual",
      headers: { "User-Agent": USER_AGENT },
      signal: AbortSignal.timeout(8_000),
    });
    const loc = res.headers.get("location") ?? "";
    const isRedirect = res.status >= 300 && res.status < 400;
    return isRedirect && /^https:\/\//i.test(loc);
  } catch {
    return null;
  }
}

/** Best-effort RFC 9116 security.txt presence check. */
async function checkSecurityTxt(origin: string): Promise<boolean | null> {
  for (const path of ["/.well-known/security.txt", "/security.txt"]) {
    try {
      const res = await fetch(`${origin}${path}`, {
        method: "GET",
        redirect: "follow",
        headers: { "User-Agent": USER_AGENT },
        signal: AbortSignal.timeout(6_000),
      });
      await res.arrayBuffer().catch(() => undefined);
      if (res.status === 200) return true;
    } catch {
      /* try next path */
    }
  }
  return false;
}

// ---- Category builders ----

function buildTransport(
  finalUrl: string,
  hsts: string | null,
  httpToHttps: boolean | null,
): CategoryResult {
  const checks: CheckResult[] = [];
  const isHttps = finalUrl.startsWith("https://");

  checks.push(
    isHttps
      ? check("https", "Served over HTTPS", "pass", 10, "The site responded over an encrypted TLS connection.", finalUrl)
      : check(
          "https",
          "Served over HTTPS",
          "fail",
          10,
          "The site served content over plain HTTP. Traffic can be read or modified in transit.",
          finalUrl,
          "Obtain a TLS certificate (e.g. Let's Encrypt) and serve all traffic over HTTPS.",
        ),
  );

  if (httpToHttps === null) {
    checks.push(check("http-redirect", "HTTP → HTTPS redirect", "info", 0, "Could not determine whether plain HTTP redirects to HTTPS (no HTTP listener or request blocked)."));
  } else if (httpToHttps) {
    checks.push(check("http-redirect", "HTTP → HTTPS redirect", "pass", 5, "Plain HTTP requests are redirected to HTTPS."));
  } else {
    checks.push(
      check(
        "http-redirect",
        "HTTP → HTTPS redirect",
        isHttps ? "warn" : "fail",
        5,
        "Plain HTTP is not redirected to HTTPS, leaving an unencrypted entry point.",
        undefined,
        "Configure a 301 redirect from http:// to https:// for all paths.",
      ),
    );
  }

  if (!hsts) {
    checks.push(
      check(
        "hsts",
        "HTTP Strict Transport Security",
        "fail",
        10,
        "No HSTS header. Browsers may still attempt HTTP, exposing users to SSL-stripping on the first visit.",
        undefined,
        "Add: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
      ),
    );
  } else {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
    const includeSub = /includesubdomains/i.test(hsts);
    const strong = maxAge >= 15_552_000 && includeSub; // >= 180 days + subdomains
    checks.push(
      strong
        ? check("hsts", "HTTP Strict Transport Security", "pass", 10, "HSTS is set with a strong max-age and includeSubDomains.", hsts)
        : check(
            "hsts",
            "HTTP Strict Transport Security",
            "warn",
            10,
            maxAge < 15_552_000
              ? "HSTS is present but max-age is short (< 180 days)."
              : "HSTS is present but does not include subdomains.",
            hsts,
            "Use max-age of at least 63072000 (2 years) and add includeSubDomains.",
          ),
    );
  }

  return toCategory("transport", "Transport Security", checks);
}

function buildHeaders(get: (n: string) => string | null): CategoryResult {
  const checks: CheckResult[] = [];

  // Content-Security-Policy
  const csp = get("content-security-policy");
  if (!csp) {
    checks.push(
      check(
        "csp",
        "Content-Security-Policy",
        "fail",
        12,
        "No CSP. The page has no policy-level defence against cross-site scripting or content injection.",
        undefined,
        "Define a CSP starting from default-src 'self' and tighten script/style sources from there.",
      ),
    );
  } else {
    const lower = csp.toLowerCase();
    const unsafe = lower.includes("unsafe-inline") || lower.includes("unsafe-eval") || /default-src[^;]*\*/.test(lower);
    checks.push(
      unsafe
        ? check(
            "csp",
            "Content-Security-Policy",
            "warn",
            12,
            "CSP is present but weakened by 'unsafe-inline', 'unsafe-eval', or a wildcard source, which undercuts its protection.",
            csp,
            "Remove unsafe-inline/unsafe-eval and wildcards; use nonces or hashes for inline scripts.",
          )
        : check("csp", "Content-Security-Policy", "pass", 12, "A Content-Security-Policy is defined without obvious wildcard or unsafe directives.", csp),
    );
  }

  // Clickjacking: X-Frame-Options OR CSP frame-ancestors
  const xfo = get("x-frame-options");
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  if (xfo || frameAncestors) {
    checks.push(
      check(
        "clickjacking",
        "Clickjacking protection",
        "pass",
        8,
        "Framing is restricted via " + (frameAncestors ? "CSP frame-ancestors." : `X-Frame-Options (${xfo}).`),
        xfo ?? "frame-ancestors directive",
      ),
    );
  } else {
    checks.push(
      check(
        "clickjacking",
        "Clickjacking protection",
        "fail",
        8,
        "Nothing restricts the site from being embedded in a frame, enabling clickjacking.",
        undefined,
        "Add Content-Security-Policy frame-ancestors 'self' (preferred) or X-Frame-Options: SAMEORIGIN.",
      ),
    );
  }

  // X-Content-Type-Options
  const xcto = get("x-content-type-options");
  checks.push(
    xcto && xcto.toLowerCase().includes("nosniff")
      ? check("xcto", "X-Content-Type-Options", "pass", 6, "MIME-type sniffing is disabled with nosniff.", xcto)
      : check("xcto", "X-Content-Type-Options", "fail", 6, "Browsers may MIME-sniff responses, which can turn benign uploads into executable content.", xcto ?? undefined, "Add: X-Content-Type-Options: nosniff"),
  );

  // Referrer-Policy
  const ref = get("referrer-policy");
  if (!ref) {
    checks.push(check("referrer", "Referrer-Policy", "warn", 6, "No Referrer-Policy. Full URLs may leak to third parties via the Referer header.", undefined, "Add: Referrer-Policy: strict-origin-when-cross-origin"));
  } else if (/unsafe-url/i.test(ref)) {
    checks.push(check("referrer", "Referrer-Policy", "warn", 6, "Referrer-Policy is set to unsafe-url, which leaks full URLs even to insecure origins.", ref, "Use strict-origin-when-cross-origin or no-referrer."));
  } else {
    checks.push(check("referrer", "Referrer-Policy", "pass", 6, "A privacy-preserving Referrer-Policy is set.", ref));
  }

  // Permissions-Policy
  const pp = get("permissions-policy") || get("feature-policy");
  checks.push(
    pp
      ? check("permissions", "Permissions-Policy", "pass", 4, "A Permissions-Policy restricts access to powerful browser features.", pp)
      : check("permissions", "Permissions-Policy", "warn", 4, "No Permissions-Policy. Embedded content can request features like camera, geolocation, or microphone.", undefined, "Add a Permissions-Policy disabling unused features, e.g. geolocation=(), camera=(), microphone=()."),
  );

  // Cross-Origin-Opener-Policy (isolation)
  const coop = get("cross-origin-opener-policy");
  checks.push(
    coop
      ? check("coop", "Cross-Origin-Opener-Policy", "pass", 4, "COOP is set, isolating the browsing context from cross-origin windows.", coop)
      : check("coop", "Cross-Origin-Opener-Policy", "warn", 4, "No COOP. The page shares its browsing-context group with cross-origin openers.", undefined, "Add: Cross-Origin-Opener-Policy: same-origin"),
  );

  return toCategory("headers", "Security Headers", checks);
}

function buildCookies(cookies: string[]): CategoryResult {
  if (cookies.length === 0) {
    return toCategory("cookies", "Cookies", [
      check("cookies-none", "No cookies observed", "info", 0, "The response set no cookies, so cookie security flags do not apply."),
    ]);
  }

  const total = cookies.length;
  const named = cookies.map((c) => c.split("=")[0].trim());
  let secure = 0;
  let httpOnly = 0;
  let sameSite = 0;
  for (const c of cookies) {
    const lower = c.toLowerCase();
    if (/;\s*secure/.test(lower)) secure++;
    if (/;\s*httponly/.test(lower)) httpOnly++;
    if (/;\s*samesite=/.test(lower)) sameSite++;
  }

  const flagCheck = (
    id: string,
    name: string,
    count: number,
    flag: string,
    why: string,
    fix: string,
  ): CheckResult => {
    const status: CheckStatus = count === total ? "pass" : count === 0 ? "fail" : "warn";
    const detail =
      status === "pass"
        ? `All ${total} cookie(s) set the ${flag} attribute.`
        : `${count}/${total} cookie(s) set ${flag}. ${why}`;
    return check(id, name, status, 5, detail, named.join(", "), status === "pass" ? undefined : fix);
  };

  return toCategory("cookies", "Cookies", [
    flagCheck("cookie-secure", "Secure cookies", secure, "Secure", "Cookies without Secure can be sent over plain HTTP.", "Add the Secure attribute to every cookie."),
    flagCheck("cookie-httponly", "HttpOnly cookies", httpOnly, "HttpOnly", "Cookies without HttpOnly are readable by JavaScript (XSS theft risk).", "Add HttpOnly to session and auth cookies."),
    flagCheck("cookie-samesite", "SameSite cookies", sameSite, "SameSite", "Cookies without SameSite offer weaker CSRF protection.", "Set SameSite=Lax or SameSite=Strict (use None;Secure only when cross-site is required)."),
  ]);
}

function buildDisclosure(get: (n: string) => string | null): CategoryResult {
  const checks: CheckResult[] = [];
  const hasVersion = (v: string | null) => !!v && /\d+\.\d+/.test(v);

  const server = get("server");
  checks.push(
    hasVersion(server)
      ? check("server", "Server banner", "warn", 4, "The Server header reveals software and version, helping attackers match known exploits.", server ?? undefined, "Suppress or genericise the Server header.")
      : check("server", "Server banner", "pass", 4, server ? "The Server header does not expose a specific version." : "No Server header is exposed.", server ?? undefined),
  );

  const poweredBy = get("x-powered-by");
  checks.push(
    poweredBy
      ? check("powered-by", "X-Powered-By", "warn", 3, "X-Powered-By discloses the underlying framework/runtime.", poweredBy, "Remove the X-Powered-By header.")
      : check("powered-by", "X-Powered-By", "pass", 3, "No X-Powered-By header is exposed."),
  );

  const aspNet = get("x-aspnet-version") || get("x-aspnetmvc-version");
  checks.push(
    aspNet
      ? check("aspnet", "Framework version headers", "warn", 3, "A framework version header is exposed.", aspNet, "Remove X-AspNet-Version / X-AspNetMvc-Version headers.")
      : check("aspnet", "Framework version headers", "pass", 3, "No framework version headers are exposed."),
  );

  return toCategory("disclosure", "Information Disclosure", checks);
}

function buildHygiene(securityTxt: boolean | null, tls: Awaited<ReturnType<typeof inspectTls>>): CategoryResult {
  const checks: CheckResult[] = [];

  if (securityTxt === null) {
    checks.push(check("securitytxt", "security.txt", "info", 0, "Could not check for a security.txt disclosure policy."));
  } else if (securityTxt) {
    checks.push(check("securitytxt", "security.txt", "pass", 4, "A security.txt file is published, giving researchers a disclosure channel.", "/.well-known/security.txt"));
  } else {
    checks.push(check("securitytxt", "security.txt", "warn", 4, "No security.txt. Researchers have no documented way to report vulnerabilities.", undefined, "Publish /.well-known/security.txt per RFC 9116 with a contact and policy."));
  }

  if (!tls) {
    checks.push(check("tls", "TLS certificate", "info", 0, "TLS inspection was unavailable for this host."));
  } else {
    const oldProtocol = tls.protocol ? /TLSv1(\.[01])?$/.test(tls.protocol) : false;
    if (!tls.authorized || (tls.daysToExpiry !== null && tls.daysToExpiry <= 0)) {
      checks.push(
        check("tls", "TLS certificate", "fail", 6, `Certificate problem: ${tls.authorizationError ?? "expired"}.`, `${tls.protocol ?? "?"}, issuer ${tls.issuer ?? "?"}`, "Replace the certificate and ensure the chain is valid and current."),
      );
    } else if (oldProtocol || (tls.daysToExpiry !== null && tls.daysToExpiry <= 14)) {
      checks.push(
        check("tls", "TLS certificate", "warn", 6, oldProtocol ? `Negotiated an outdated protocol (${tls.protocol}).` : `Certificate expires in ${tls.daysToExpiry} day(s).`, `${tls.protocol ?? "?"}, issuer ${tls.issuer ?? "?"}`, oldProtocol ? "Disable TLS 1.0/1.1; require TLS 1.2+." : "Renew the certificate before it expires."),
      );
    } else {
      checks.push(
        check("tls", "TLS certificate", "pass", 6, `Valid certificate over ${tls.protocol}, ${tls.daysToExpiry} day(s) to expiry.`, `issuer ${tls.issuer ?? "?"}`),
      );
    }
  }

  return toCategory("hygiene", "Hygiene & Disclosure", checks);
}

function buildReputation(rep: IpReputation): CategoryResult {
  const checks: CheckResult[] = [];

  if (!rep.enabled) {
    checks.push(
      check("ip-reputation", "IP reputation (AbuseIPDB)", "info", 0, "Set ABUSEIPDB_API_KEY to check the host's IP against the AbuseIPDB abuse database."),
    );
  } else if (rep.error || rep.ip == null) {
    checks.push(
      check("ip-reputation", "IP reputation (AbuseIPDB)", "info", 0, rep.error ?? "IP reputation was unavailable for this host."),
    );
  } else if (rep.isPublic === false) {
    checks.push(
      check("ip-reputation", "IP reputation (AbuseIPDB)", "info", 0, "The host resolves to a private/non-routable IP, which AbuseIPDB does not track.", rep.ip),
    );
  } else {
    const score = rep.abuseConfidenceScore ?? 0;
    const observed = `${rep.ip} · score ${score}/100 · ${rep.totalReports ?? 0} report(s)${rep.countryCode ? ` · ${rep.countryCode}` : ""}`;
    if (score >= 50) {
      checks.push(
        check("ip-reputation", "IP reputation (AbuseIPDB)", "fail", 8, `The host's IP has a high abuse-confidence score (${score}/100) on AbuseIPDB.`, observed, "Investigate why this IP is reported; if it is shared hosting, consider a dedicated or reputable IP."),
      );
    } else if (score >= 10) {
      checks.push(
        check("ip-reputation", "IP reputation (AbuseIPDB)", "warn", 8, `The host's IP has some abuse reports (score ${score}/100) on AbuseIPDB.`, observed, "Review the AbuseIPDB reports for this IP to confirm they are not your activity."),
      );
    } else {
      checks.push(
        check("ip-reputation", "IP reputation (AbuseIPDB)", "pass", 8, `The host's IP is clean on AbuseIPDB (score ${score}/100).`, observed),
      );
    }
  }

  return toCategory("reputation", "IP Reputation", checks);
}

/**
 * Scans a single URL and returns a graded security posture.
 * Passive only: GET/HEAD to the target, a security.txt lookup, and one TLS
 * handshake. No fuzzing, injection, or authentication testing.
 */
export async function scanUrl(input: string): Promise<ScanResult> {
  const started = Date.now();
  const scannedAt = new Date().toISOString();

  let normalized: NormalizedUrl;
  try {
    normalized = normalizeUrl(input);
  } catch {
    return {
      url: input,
      finalUrl: input,
      scannedAt,
      reachable: false,
      error: "That does not look like a valid URL or hostname.",
      score: null,
      grade: "N/A",
      categories: [],
      meta: { durationMs: Date.now() - started },
    };
  }

  // Build candidate URLs. If the user gave no scheme, try https then http.
  const candidates = normalized.schemeProvided
    ? [normalized.href]
    : [normalized.href, normalized.href.replace(/^https:\/\//, "http://")];

  let outcome: FetchOutcome | null = null;
  let lastError = "";
  for (const candidate of candidates) {
    try {
      outcome = await fetchTarget(candidate);
      break;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  if (!outcome) {
    return {
      url: normalized.href,
      finalUrl: normalized.href,
      scannedAt,
      reachable: false,
      error: `Could not reach the host: ${lastError}`,
      score: null,
      grade: "N/A",
      categories: [],
      meta: { durationMs: Date.now() - started },
    };
  }

  const { response, finalUrl } = outcome;
  const get = (n: string) => response.headers.get(n);
  const finalHost = (() => {
    try {
      return new URL(finalUrl).hostname;
    } catch {
      return normalized.host;
    }
  })();
  const finalOrigin = (() => {
    try {
      return new URL(finalUrl).origin;
    } catch {
      return normalized.origin;
    }
  })();

  // Best-effort secondary lookups, run concurrently.
  const [httpToHttps, securityTxt, tls, reputation] = await Promise.all([
    checkHttpToHttps(finalHost),
    checkSecurityTxt(finalOrigin),
    finalUrl.startsWith("https://") ? inspectTls(finalHost) : Promise.resolve(null),
    checkIpReputation(finalHost),
  ]);

  const cookies =
    typeof (response.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === "function"
      ? (response.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
      : [];

  const categories: CategoryResult[] = [
    buildTransport(finalUrl, get("strict-transport-security"), httpToHttps),
    buildHeaders(get),
    buildCookies(cookies),
    buildDisclosure(get),
    buildHygiene(securityTxt, tls),
    buildReputation(reputation),
  ];

  const maxTotal = categories.reduce((s, c) => s + c.max, 0);
  const earnedTotal = categories.reduce((s, c) => s + c.earned, 0);
  const score = maxTotal > 0 ? Math.round((earnedTotal / maxTotal) * 100) : 0;

  return {
    url: normalized.href,
    finalUrl,
    scannedAt,
    reachable: true,
    statusCode: response.status,
    redirected: response.redirected,
    httpToHttpsRedirect: httpToHttps,
    score,
    grade: gradeFromScore(score),
    categories,
    meta: {
      server: get("server") ?? undefined,
      poweredBy: get("x-powered-by") ?? undefined,
      durationMs: Date.now() - started,
      tls,
      reputation,
    },
  };
}
