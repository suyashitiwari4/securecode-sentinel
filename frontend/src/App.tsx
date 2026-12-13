import { useCallback, useEffect, useState } from "react";
import { listScans, startScan } from "./api";
import ComparePage from "./ComparePage";
import FindingsPage from "./FindingsPage";
import Overview from "./Overview";
import type { Scan } from "./types";
import "./App.css";

type View = "scans" | "overview";

export default function App() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [view, setView] = useState<View>("scans");
  const [openScan, setOpenScan] = useState<Scan | null>(null);
  const [compare, setCompare] = useState<{ current: Scan; baseline: Scan } | null>(null);
  const [checked, setChecked] = useState<string[]>([]);

  const refresh = useCallback(async () => {
    try {
      setScans(await listScans());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not reach the API");
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const anyRunning = scans.some((s) => s.status === "running");
  useEffect(() => {
    if (!anyRunning) return;
    const timer = setInterval(refresh, 2000);
    return () => clearInterval(timer);
  }, [anyRunning, refresh]);

  async function handleRunScan() {
    setStarting(true);
    try {
      await startScan();
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start scan");
    } finally {
      setStarting(false);
    }
  }

  function toggleChecked(id: string) {
    setChecked((prev) =>
      prev.includes(id)
        ? prev.filter((x) => x !== id)
        : prev.length >= 2
        ? [prev[1], id]
        : [...prev, id]
    );
  }

  function handleCompare() {
    const picked = scans
      .filter((s) => checked.includes(s.id))
      .sort((a, b) => a.created_at.localeCompare(b.created_at));
    if (picked.length === 2) setCompare({ baseline: picked[0], current: picked[1] });
  }

  if (openScan) return <FindingsPage scan={openScan} onBack={() => setOpenScan(null)} />;
  if (compare)
    return (
      <ComparePage current={compare.current} baseline={compare.baseline} onBack={() => setCompare(null)} />
    );

  return (
    <main className="container">
      <header className="header">
        <h1>SecureCode Sentinel</h1>
        <button onClick={handleRunScan} disabled={starting || anyRunning}>
          {starting || anyRunning ? "Scanning..." : "Run scan"}
        </button>
      </header>

      <nav className="tabs">
        <button className={view === "scans" ? "tab active" : "tab"} onClick={() => setView("scans")}>
          Scans
        </button>
        <button className={view === "overview" ? "tab active" : "tab"} onClick={() => setView("overview")}>
          Overview
        </button>
      </nav>

      {error && <p className="error">{error}</p>}

      {view === "overview" && <Overview scans={scans} />}

      {view === "scans" && (
        <>
          <div className="toolbar">
            <p className="muted">Click a finished scan to see its findings, or tick two to compare.</p>
            <button onClick={handleCompare} disabled={checked.length !== 2}>
              Compare selected
            </button>
          </div>
          <table>
            <thead>
              <tr>
                <th></th>
                <th>Started</th>
                <th>Target</th>
                <th>Status</th>
                <th>Findings</th>
                <th>High</th>
                <th>Medium</th>
                <th>Low</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr
                  key={s.id}
                  className={s.status === "running" ? "" : "clickable"}
                  onClick={() => s.status !== "running" && setOpenScan(s)}
                >
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={checked.includes(s.id)}
                      disabled={s.status === "running"}
                      onChange={() => toggleChecked(s.id)}
                    />
                  </td>
                  <td>{new Date(s.created_at).toLocaleString()}</td>
                  <td>{s.target}</td>
                  <td>
                    <span className={`badge ${s.status}`}>{s.status}</span>
                  </td>
                  <td>{s.finding_count}</td>
                  <td>{s.severity_counts.HIGH ?? 0}</td>
                  <td>{s.severity_counts.MEDIUM ?? 0}</td>
                  <td>{s.severity_counts.LOW ?? 0}</td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={8}>No scans yet. Click "Run scan".</td>
                </tr>
              )}
            </tbody>
          </table>
        </>
      )}
    </main>
  );
}