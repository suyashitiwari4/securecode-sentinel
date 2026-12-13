import { useEffect, useState } from "react";
import { listFindings } from "./api";
import type { Scan, Severity } from "./types";

const SEVERITIES: Severity[] = ["HIGH", "MEDIUM", "LOW"];

export default function Overview({ scans }: { scans: Scan[] }) {
  // The API returns scans newest first.
  const latest = scans.find((s) => s.status === "completed" || s.status === "partial");
  const latestId = latest?.id;
  const [openCount, setOpenCount] = useState<number | null>(null);

  useEffect(() => {
    if (!latestId) return;
    let cancelled = false;
    listFindings({ scan_id: latestId, status: "OPEN", limit: "1" })
      .then((r) => !cancelled && setOpenCount(r.total))
      .catch(() => !cancelled && setOpenCount(null));
    return () => {
      cancelled = true;
    };
  }, [latestId]);

  const counts = latest?.severity_counts ?? {};
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] ?? 0));
  const problemScans = scans.filter((s) => s.status === "partial" || s.status === "failed").length;

  return (
    <section>
      <div className="cards">
        <div className="card">
          <div className="card-number">{scans.length}</div>
          <div>Total scans</div>
        </div>
        <div className="card">
          <div className="card-number">{latest?.finding_count ?? 0}</div>
          <div>Findings in latest scan</div>
        </div>
        <div className="card">
          <div className="card-number">{openCount ?? "-"}</div>
          <div>Still open (latest scan)</div>
        </div>
        <div className="card">
          <div className="card-number">{problemScans}</div>
          <div>Partial or failed scans</div>
        </div>
      </div>

      <h3>Severity breakdown (latest scan)</h3>
      {!latest && <p className="muted">No finished scans yet.</p>}
      {latest &&
        SEVERITIES.map((sev) => {
          const n = counts[sev] ?? 0;
          return (
            <div className="bar-row" key={sev}>
              <span className="bar-label">{sev}</span>
              <div className="bar-track">
                <div className={`bar-fill sev-${sev}`} style={{ width: `${(n / max) * 100}%` }} />
              </div>
              <span className="bar-value">{n}</span>
            </div>
          );
        })}

      <h3>Recently scanned</h3>
      <ul>
        {scans.slice(0, 5).map((s) => (
          <li key={s.id}>
            {s.target} · {new Date(s.created_at).toLocaleString()} · {s.status}
          </li>
        ))}
        {scans.length === 0 && <li>Nothing yet.</li>}
      </ul>
    </section>
  );
}