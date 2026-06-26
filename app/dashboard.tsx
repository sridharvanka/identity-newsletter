"use client";

import { useEffect, useMemo, useState } from "react";
import type { Improvement, Vulnerability } from "@/lib/types";

type Props = {
  initialRows: Vulnerability[];
  initialImprovements: Improvement[];
};

type ActiveTab = "risks" | "improvements";

function formatDate(value?: string) {
  if (!value) return "Unknown";
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric"
  }).format(new Date(value));
}

export default function Dashboard({ initialRows, initialImprovements }: Props) {
  const [rows, setRows] = useState(initialRows);
  const [improvements] = useState(initialImprovements);
  const [activeTab, setActiveTab] = useState<ActiveTab>("risks");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("Ready");
  const [isIngesting, setIsIngesting] = useState(false);
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  useEffect(() => {
    if (!isIngesting || !startedAt) return;

    const timer = window.setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - startedAt) / 1000));
    }, 1000);

    return () => window.clearInterval(timer);
  }, [isIngesting, startedAt]);

  const filteredRows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return rows;

    return rows.filter((row) =>
      [row.cveId, row.vendor, row.affectedSystem, row.remediationSummary, row.sourceName]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    );
  }, [query, rows]);

  const filteredImprovements = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return improvements;

    return improvements.filter((item) =>
      [item.category, item.title, item.vendor, item.whyItMatters, item.securityAction, item.sourceName]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    );
  }, [query, improvements]);

  const metrics = useMemo(() => {
    return {
      total: rows.length,
      critical: rows.filter((row) => row.severityScore >= 9).length,
      kev: rows.filter((row) => row.exploitedInWild).length,
      maxScore: rows.length ? Math.max(...rows.map((row) => row.severityScore)).toFixed(1) : "0.0"
    };
  }, [rows]);

  async function runIngest() {
    const start = Date.now();
    setStartedAt(start);
    setElapsedSeconds(0);
    setIsIngesting(true);
    setActiveTab("risks");
    setStatus("Fetching CISA KEV and NVD, then batching identity triage");

    try {
      const response = await fetch("/api/ingest", { method: "POST" });
      const payload = await response.json();
      const elapsed = Math.max(1, Math.round((Date.now() - start) / 1000));

      if (!response.ok) {
        throw new Error(payload.errors?.[0] ?? payload.error ?? "Ingest failed");
      }

      setRows(payload.vulnerabilities);
      const suffix = payload.errors?.length ? ` (${payload.errors[0]})` : "";
      setStatus(
        `Done in ${elapsed}s: scanned ${payload.scanned}, triaged ${payload.candidates} candidates in ${payload.modelCalls} model calls, accepted ${payload.accepted}${suffix}`
      );
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Ingest failed");
    } finally {
      setIsIngesting(false);
      setStartedAt(null);
    }
  }

  return (
    <main className="shell">
      <section className="topbar">
        <div>
          <p className="eyebrow">Identity vulnerability intelligence</p>
          <h1>Identity Risk Brief</h1>
          <p className="subhead">
            CVEs, exploited vulnerabilities, deployable identity upgrades, and remediation actions for IAM, SSO,
            federation, token, MFA, and passkey infrastructure.
          </p>
        </div>
        <div className="actions">
          <a className="button secondary" href="/api/vulnerabilities">
            Export JSON
          </a>
          <button className="button" onClick={runIngest} disabled={isIngesting}>
            {isIngesting ? `Running ${elapsedSeconds}s` : "Run ingest"}
          </button>
        </div>
      </section>

      <section className="tabs" aria-label="Views">
        <button className={activeTab === "risks" ? "active" : ""} onClick={() => setActiveTab("risks")}>Risks</button>
        <button className={activeTab === "improvements" ? "active" : ""} onClick={() => setActiveTab("improvements")}>Improvements</button>
      </section>

      {isIngesting ? (
        <section className="ingest-panel" aria-live="polite">
          <div className="progress-bar">
            <span />
          </div>
          <div>
            <strong>Ingest running</strong>
            <p>{status}</p>
          </div>
        </section>
      ) : null}

      {activeTab === "risks" ? (
        <section className="metric-grid" aria-label="Risk summary">
          <div className="metric">
            <span>Total findings</span>
            <strong>{metrics.total}</strong>
          </div>
          <div className="metric">
            <span>Critical</span>
            <strong>{metrics.critical}</strong>
          </div>
          <div className="metric">
            <span>Active exploit</span>
            <strong>{metrics.kev}</strong>
          </div>
          <div className="metric">
            <span>Top CVSS</span>
            <strong>{metrics.maxScore}</strong>
          </div>
        </section>
      ) : (
        <section className="metric-grid" aria-label="Improvement summary">
          <div className="metric">
            <span>Total improvements</span>
            <strong>{improvements.length}</strong>
          </div>
          <div className="metric">
            <span>Available</span>
            <strong>{improvements.filter((item) => item.maturity === "available").length}</strong>
          </div>
          <div className="metric">
            <span>Preview</span>
            <strong>{improvements.filter((item) => item.maturity === "preview").length}</strong>
          </div>
          <div className="metric">
            <span>Emerging</span>
            <strong>{improvements.filter((item) => item.maturity === "emerging").length}</strong>
          </div>
        </section>
      )}

      <section className="toolbar">
        <label className="filter">
          <span className="muted">Filter</span>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={activeTab === "risks" ? "CVE, vendor, product, action" : "category, vendor, action"}
          />
        </label>
        <div className="status">{activeTab === "risks" ? status : "Identity improvements worth evaluating"}</div>
      </section>

      {activeTab === "risks" ? (
        <section className="table-wrap">
          {filteredRows.length === 0 ? (
            <div className="empty">No matching identity risks.</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>CVSS</th>
                  <th>CVE</th>
                  <th>Vendor</th>
                  <th>Affected product</th>
                  <th>Required action</th>
                  <th>Source</th>
                  <th>Published</th>
                  <th>Active exploit</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <span className={`score ${row.severityLabel}`}>{row.severityScore.toFixed(1)}</span>
                    </td>
                    <td className="mono">{row.cveId}</td>
                    <td className="vendor">{row.vendor}</td>
                    <td>{row.affectedSystem}</td>
                    <td>{row.remediationSummary}</td>
                    <td>
                      <a href={row.sourceUrl} target="_blank" rel="noreferrer">
                        {row.sourceName}
                      </a>
                    </td>
                    <td>{formatDate(row.publishedAt)}</td>
                    <td>{row.exploitedInWild ? <span className="kev">CISA KEV</span> : <span className="muted">No KEV</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      ) : (
        <section className="table-wrap">
          {filteredImprovements.length === 0 ? (
            <div className="empty">No matching identity improvements.</div>
          ) : (
            <table className="improvements-table">
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Improvement</th>
                  <th>Vendor</th>
                  <th>Why it matters</th>
                  <th>Security action</th>
                  <th>Maturity</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {filteredImprovements.map((item) => (
                  <tr key={item.id}>
                    <td className="vendor">{item.category}</td>
                    <td>{item.title}</td>
                    <td>{item.vendor}</td>
                    <td>{item.whyItMatters}</td>
                    <td>{item.securityAction}</td>
                    <td><span className={`maturity ${item.maturity}`}>{item.maturity}</span></td>
                    <td>
                      <a href={item.sourceUrl} target="_blank" rel="noreferrer">
                        {item.sourceName}
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}
    </main>
  );
}
