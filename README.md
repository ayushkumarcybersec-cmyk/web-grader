# Aegis — Web Security Posture Grader

Enter a URL, get a graded report of its **HTTP security headers, TLS, cookies, and information-disclosure hygiene** — plus an optional **AI-written remediation report** that translates the findings into plain language for the team that owns the site.

Aegis is a passive assessment tool in the spirit of `securityheaders.com` and Mozilla Observatory: it reads what a server already returns and grades it against current best practice. It does **not** probe, fuzz, or attempt to exploit anything.

---

## Why it exists

App pentesting is only half the job — the other half is explaining what you found to the people who have to fix it. Aegis does both: a deterministic technical grade for the engineer, and an AI-generated remediation report that frames each issue as business and user risk for the team that owns the site.

- **Deterministic core** — the grade and findings are computed in code, so they're reproducible and work with no API key.
- **AI as an enhancement layer** — Claude turns the raw findings into a prioritised, internal remediation report. Set `ANTHROPIC_API_KEY` to enable it.

---

## Sample output

Run against two live sites via the CLI (`npm run scan -- <url>`):

```
  https://github.com/
  Grade A  (88/100)  ·  HTTP 200

  Transport Security      100%   PASS HTTPS · PASS HTTP→HTTPS · PASS HSTS
  Security Headers         75%   WARN CSP · PASS clickjacking · PASS nosniff · ...
  Cookies                  83%   PASS Secure · WARN HttpOnly · PASS SameSite
  Information Disclosure  100%   PASS server banner · PASS X-Powered-By · ...
  Hygiene & Disclosure    100%   PASS security.txt · PASS TLS certificate
```

```
  https://archive.ubuntu.com/
  Grade D  (53/100)  ·  HTTP 200

  Security Headers         18%   FAIL CSP · FAIL clickjacking · FAIL nosniff · ...
  Transport Security       50%   PASS HTTPS · WARN HTTP→HTTPS · FAIL HSTS
```

---

## What it checks

Each check is `pass` / `warn` / `fail` / `info`. The score is the percentage of weighted points earned (`pass` = full, `warn` = half, `fail` = zero, `info` = not scored), mapped to a letter grade (A+ ≥ 95, A ≥ 85, B ≥ 75, C ≥ 65, D ≥ 50, else F).

| Category | Checks |
| --- | --- |
| **Transport Security** | HTTPS in use · HTTP→HTTPS redirect · HSTS (`max-age`, `includeSubDomains`) |
| **Security Headers** | Content-Security-Policy (flags `unsafe-inline`/`unsafe-eval`/wildcards) · clickjacking (`X-Frame-Options` or CSP `frame-ancestors`) · `X-Content-Type-Options` · `Referrer-Policy` · `Permissions-Policy` · `Cross-Origin-Opener-Policy` |
| **Cookies** | `Secure` · `HttpOnly` · `SameSite` (evaluated per `Set-Cookie`) |
| **Information Disclosure** | `Server` version banner · `X-Powered-By` · framework version headers |
| **Hygiene & Disclosure** | RFC 9116 `security.txt` · TLS certificate validity, issuer, expiry, and negotiated protocol |
| **IP Reputation** | AbuseIPDB abuse-confidence score for the host's resolved IP (requires `ABUSEIPDB_API_KEY`; shown as info-only without it) |

---

## Run it locally

Requires Node 18+ (developed on Node 22).

```bash
npm install
npm run dev          # http://localhost:3000
```

Optionally enable the AI remediation report:

```bash
cp .env.example .env
# add your key from https://console.anthropic.com/
echo "ANTHROPIC_API_KEY=sk-ant-..." >> .env
```

Optionally enable the AbuseIPDB IP reputation check (free key, 1,000 checks/day at
https://www.abuseipdb.com/account/api):

```bash
echo "ABUSEIPDB_API_KEY=..." >> .env
```

CLI (deterministic grade only, no key needed):

```bash
npm run scan -- example.com
npm run scan -- https://your-site.com
```

---

## Deploy

Built on Next.js, so it deploys to Vercel in a couple of clicks:

1. Push this repo to GitHub.
2. Import it at [vercel.com/new](https://vercel.com/new).
3. Add `ANTHROPIC_API_KEY` as an environment variable (optional, for the AI brief).
4. Deploy.

The scan runs on the **Node.js runtime** (it uses `node:tls` for certificate inspection), so it works on Vercel serverless functions or any Node host. The browser never talks to the target directly — all requests are made server-side, which sidesteps CORS and keeps the API key off the client.

---

## Scope and ethics

Aegis performs **passive** assessment only: a `GET`/`HEAD` to the target, a `security.txt` lookup, a check for an HTTP→HTTPS redirect, and a single TLS handshake. There is no port scanning, path fuzzing, injection, or authentication testing.

> Only scan systems you own or are explicitly authorised to assess.

---

## Limitations & roadmap

- CSP analysis is heuristic (it flags obvious weaknesses, not every misconfiguration). A full CSP parser would catch more.
- TLS grading covers certificate validity, expiry, and protocol — not full cipher-suite evaluation. SSL Labs remains the reference for deep TLS.
- Possible additions: cipher-suite grading, subresource-integrity checks, a CSP directive parser, batch scanning, and historical grade tracking.

---

## Tech stack

Next.js (App Router) · TypeScript · server-side `fetch` + `node:tls` · Anthropic SDK (`claude-sonnet-4-6`) · zero CSS framework (hand-written design system).

Passive checks, no exploitation.
