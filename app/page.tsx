"use client";

import { useState } from "react";
import type {
  CategoryResult,
  CheckResult,
  CheckStatus,
  ClientReport,
  ScanResult,
} from "../lib/types";

const STATUS_LABEL: Record<CheckStatus, string> = {
  pass: "PASS",
  warn: "WARN",
  fail: "FAIL",
  info: "INFO",
};

function gradeClass(grade: string): string {
  if (grade.startsWith("A")) return "grade-a";
  if (grade === "B") return "grade-b";
  if (grade === "C") return "grade-c";
  if (grade === "D") return "grade-d";
  if (grade === "F") return "grade-f";
  return "grade-na";
}

function GradeSeal({ score, grade }: { score: number | null; grade: string }) {
  const radius = 86;
  const circumference = 2 * Math.PI * radius;
  const pct = score ?? 0;
  const offset = circumference - (pct / 100) * circumference;
  return (
    <div className={`seal ${gradeClass(grade)}`}>
      <svg viewBox="0 0 200 200" className="seal-ring" aria-hidden="true">
        <circle className="seal-track" cx="100" cy="100" r={radius} />
        <circle
          className="seal-arc"
          cx="100"
          cy="100"
          r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={score === null ? circumference : offset}
          transform="rotate(-90 100 100)"
        />
      </svg>
      <div className="seal-center">
        <span className="seal-grade">{grade}</span>
        <span className="seal-score">{score === null ? "—" : `${score}/100`}</span>
      </div>
    </div>
  );
}

function StatusChip({ status }: { status: CheckStatus }) {
  return <span className={`chip chip-${status}`}>{STATUS_LABEL[status]}</span>;
}

function CheckRow({ check }: { check: CheckResult }) {
  return (
    <div className="check">
      <div className="check-head">
        <StatusChip status={check.status} />
        <span className="check-name">{check.name}</span>
      </div>
      <p className="check-detail">{check.detail}</p>
      {check.observed && <code className="check-observed">{check.observed}</code>}
      {check.remediation && (
        <p className="check-fix">
          <span className="check-fix-label">Fix</span>
          {check.remediation}
        </p>
      )}
    </div>
  );
}

function CategoryPanel({ category }: { category: CategoryResult }) {
  const ratio = category.max > 0 ? Math.round((category.earned / category.max) * 100) : null;
  return (
    <section className="panel">
      <header className="panel-head">
        <h3>{category.title}</h3>
        {ratio !== null && <span className="panel-score">{ratio}%</span>}
      </header>
      <div className="panel-body">
        {category.checks.map((c) => (
          <CheckRow key={c.id} check={c} />
        ))}
      </div>
    </section>
  );
}

function ClientReportPanel({ report, loading }: { report: ClientReport | null; loading: boolean }) {
  return (
    <section className="report">
      <header className="report-head">
        <h3>Internal remediation report</h3>
        <span className="report-badge">AI</span>
      </header>
      {loading && <p className="muted">Drafting a plain-language report from the findings…</p>}
      {!loading && report && !report.enabled && (
        <p className="muted">
          Add an <code>ANTHROPIC_API_KEY</code> to enable the AI remediation report. The graded report
          above works without it.
        </p>
      )}
      {!loading && report?.error && <p className="muted">Could not generate the report: {report.error}</p>}
      {!loading && report?.enabled && !report.error && (
        <>
          {report.executiveSummary && <p className="report-summary">{report.executiveSummary}</p>}
          {report.priorities && report.priorities.length > 0 && (
            <ol className="priorities">
              {report.priorities.map((p, i) => (
                <li key={i} className="priority">
                  <div className="priority-head">
                    <span className={`sev sev-${p.severity}`}>{p.severity}</span>
                    <span className="priority-title">{p.title}</span>
                  </div>
                  <p className="priority-why">{p.why}</p>
                  <p className="priority-fix">
                    <span className="check-fix-label">Fix</span>
                    {p.fix}
                  </p>
                </li>
              ))}
            </ol>
          )}
        </>
      )}
    </section>
  );
}

export default function Home() {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ClientReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);

  async function runScan() {
    const target = url.trim();
    if (!target || scanning) return;
    setScanning(true);
    setError(null);
    setResult(null);
    setReport(null);

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: target }),
      });
      const data = (await res.json()) as ScanResult & { error?: string };
      if (!res.ok || data.error) {
        setError(data.error ?? "Scan failed.");
        return;
      }
      setResult(data);
      if (data.reachable) void fetchReport(data);
    } catch {
      setError("Could not reach the scanner. Is the server running?");
    } finally {
      setScanning(false);
    }
  }

  async function fetchReport(scan: ScanResult) {
    setReportLoading(true);
    try {
      const res = await fetch("/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(scan),
      });
      setReport((await res.json()) as ClientReport);
    } catch {
      setReport({ enabled: true, error: "Network error while generating the brief." });
    } finally {
      setReportLoading(false);
    }
  }

  return (
    <main className="page">
      <header className="masthead">
        <div className="wordmark">
          <span className="wordmark-mark">▲</span> Aegis
        </div>
        <p className="tagline">Web security posture grader</p>
      </header>

      <section className="scanbar">
        <label htmlFor="url" className="scanbar-label">
          Target URL
        </label>
        <div className="scanbar-row">
          <input
            id="url"
            className="scanbar-input"
            type="text"
            inputMode="url"
            autoComplete="off"
            placeholder="example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && runScan()}
            disabled={scanning}
          />
          <button className="scanbar-btn" onClick={runScan} disabled={scanning || !url.trim()}>
            {scanning ? "Scanning…" : "Grade it"}
          </button>
        </div>
        <p className="notice">
          Passive assessment of publicly returned headers, TLS, and cookies. Only scan systems you
          own or are authorized to test.
        </p>
      </section>

      {error && <div className="alert">{error}</div>}

      {result && result.reachable && result.score !== null && (
        <div className="results">
          <section className="verdict">
            <GradeSeal score={result.score} grade={result.grade} />
            <div className="verdict-meta">
              <a className="verdict-url" href={result.finalUrl} target="_blank" rel="noreferrer">
                {result.finalUrl}
              </a>
              <dl className="facts">
                <div>
                  <dt>HTTP status</dt>
                  <dd>{result.statusCode}</dd>
                </div>
                {result.meta.tls?.protocol && (
                  <div>
                    <dt>TLS</dt>
                    <dd>{result.meta.tls.protocol}</dd>
                  </div>
                )}
                {result.meta.server && (
                  <div>
                    <dt>Server</dt>
                    <dd>{result.meta.server}</dd>
                  </div>
                )}
                <div>
                  <dt>Scan time</dt>
                  <dd>{result.meta.durationMs} ms</dd>
                </div>
              </dl>
            </div>
          </section>

          <div className="grid">
            {result.categories.map((c) => (
              <CategoryPanel key={c.id} category={c} />
            ))}
          </div>

          <ClientReportPanel report={report} loading={reportLoading} />
        </div>
      )}

      {result && !result.reachable && (
        <div className="alert">{result.error ?? "The target could not be reached."}</div>
      )}

      <footer className="foot">
        <span>Passive checks, no exploitation</span>
      </footer>
    </main>
  );
}
