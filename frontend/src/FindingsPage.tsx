import { useEffect, useState } from "react";
import { listFindings, updateFindingStatus } from "./api";
import type { Finding, FindingStatus, Scan } from "./types";
import AiReviewPanel from "./AiReviewPanel"

const PAGE_SIZE = 20;
const STATUSES: FindingStatus[] = ["OPEN", "FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK"];

function useDebounced(value: string, delay = 400) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

export default function FindingsPage({ scan, onBack }: { scan: Scan; onBack: () => void }) {
  const [items, setItems] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [file, setFile] = useState("");
  const [rule, setRule] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);

  const dFile = useDebounced(file);
  const dRule = useDebounced(rule);

  useEffect(() => {
    let cancelled = false;
    const params: Record<string, string> = {
      scan_id: scan.id,
      limit: String(PAGE_SIZE),
      offset: String(page * PAGE_SIZE),
    };
    if (severity) params.severity = severity;
    if (status) params.status = status;
    if (dFile) params.file = dFile;
    if (dRule) params.rule_id = dRule;

    listFindings(params)
      .then((r) => {
        if (cancelled) return;
        setItems(r.items);
        setTotal(r.total);
        setError(null);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "Could not load findings");
      });
    return () => {
      cancelled = true;
    };
  }, [scan.id, severity, status, dFile, dRule, page]);

  async function changeStatus(finding: Finding, next: FindingStatus) {
    try {
      const updated = await updateFindingStatus(finding.id, next);
      setSelected(updated);
      setItems((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update status");
    }
  }

  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <main className="container">
      <header className="header">
        <h1>Findings</h1>
        <button onClick={onBack}>Back to scans</button>
      </header>
      <p className="muted">
        Scan from {new Date(scan.created_at).toLocaleString()} · {scan.status} · {total} matching
      </p>

      {error && <p className="error">{error}</p>}

      <div className="filters">
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(0);
          }}
        >
          <option value="">All severities</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(0);
          }}
        >
          <option value="">All statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <input
          placeholder="File contains..."
          value={file}
          onChange={(e) => {
            setFile(e.target.value);
            setPage(0);
          }}
        />
        <input
          placeholder="Rule contains..."
          value={rule}
          onChange={(e) => {
            setRule(e.target.value);
            setPage(0);
          }}
        />
      </div>

      <div className="split">
        <div className="list">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Title</th>
                <th>File</th>
                <th>Line</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {items.map((f) => (
                <tr
                  key={f.id}
                  className={`clickable ${selected?.id === f.id ? "selected" : ""}`}
                  onClick={() => setSelected(f)}
                >
                  <td>
                    <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>{f.title}</td>
                  <td>{f.file}</td>
                  <td>{f.line ?? "-"}</td>
                  <td>{f.status}</td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={5}>No findings match these filters.</td>
                </tr>
              )}
            </tbody>
          </table>

          <div className="pager">
            <button disabled={page === 0} onClick={() => setPage(page - 1)}>
              Previous
            </button>
            <span>
              Page {page + 1} of {pages}
            </span>
            <button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>
              Next
            </button>
          </div>
        </div>

        {selected && (
          <aside className="detail">
            <h3>{selected.title}</h3>
            <p>
              <span className={`badge sev-${selected.severity}`}>{selected.severity}</span>{" "}
              <span className="muted">{selected.scanner}</span>
            </p>
            <p>
              <strong>Rule:</strong> {selected.rule_id}
            </p>
            <p>
              <strong>Location:</strong> {selected.file}
              {selected.line ? `:${selected.line}` : ""}
            </p>
            <p>
              <strong>Why it was flagged:</strong> {selected.message || "No description."}
            </p>
            <p>
              <strong>Evidence:</strong>
            </p>
            <pre>{selected.evidence || "(no snippet available)"}</pre>
            <label>
              <strong>Status:</strong>{" "}
              <select
                value={selected.status}
                onChange={(e) => changeStatus(selected, e.target.value as FindingStatus)}
              >
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <AiReviewPanel key={selected.id} finding={selected} />
          </aside>
        )}
      </div>
    </main>
  );
}