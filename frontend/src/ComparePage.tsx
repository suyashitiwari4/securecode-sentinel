import { useEffect, useState } from "react";
import { compareScans } from "./api";
import type { CompareResult, Finding, Scan } from "./types";

function Section({ title, items }: { title: string; items: Finding[] }) {
  return (
    <section>
      <h3>
        {title} ({items.length})
      </h3>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>File</th>
            <th>Line</th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <tr key={f.id}>
              <td>
                <span className={`badge sev-${f.severity}`}>{f.severity}</span>
              </td>
              <td>{f.title}</td>
              <td>{f.file}</td>
              <td>{f.line ?? "-"}</td>
            </tr>
          ))}
          {items.length === 0 && (
            <tr>
              <td colSpan={4}>None</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}

export default function ComparePage({
  current,
  baseline,
  onBack,
}: {
  current: Scan;
  baseline: Scan;
  onBack: () => void;
}) {
  const [result, setResult] = useState<CompareResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    compareScans(current.id, baseline.id)
      .then((r) => !cancelled && setResult(r))
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : "Compare failed"));
    return () => {
      cancelled = true;
    };
  }, [current.id, baseline.id]);

  return (
    <main className="container">
      <header className="header">
        <h1>Compare scans</h1>
        <button onClick={onBack}>Back to scans</button>
      </header>
      <p className="muted">
        Newer: {new Date(current.created_at).toLocaleString()} · Older (baseline):{" "}
        {new Date(baseline.created_at).toLocaleString()}
      </p>

      {error && <p className="error">{error}</p>}
      {!result && !error && <p>Loading...</p>}

      {result && (
        <>
          <div className="cards">
            <div className="card">
              <div className="card-number">{result.summary.new}</div>
              <div>New</div>
            </div>
            <div className="card">
              <div className="card-number">{result.summary.resolved}</div>
              <div>Resolved</div>
            </div>
            <div className="card">
              <div className="card-number">{result.summary.still_open}</div>
              <div>Still open</div>
            </div>
          </div>
          {result.summary.new + result.summary.resolved + result.summary.still_open === 0 && (
            <p className="muted">
              No comparable findings. Scans created before fingerprints were added can't be
              compared, so run two fresh scans.
            </p>
          )}
          <Section title="New" items={result.new} />
          <Section title="Resolved" items={result.resolved} />
          <Section title="Still open" items={result.still_open} />
        </>
      )}
    </main>
  );
}