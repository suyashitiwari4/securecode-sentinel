import { useCallback, useEffect, useState } from "react";
import { listScans, startScan } from "./api";
import FindingsPage from "./FindingsPage";
import type { Scan } from "./types";
import "./App.css";

export default function App() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [openScan, setOpenScan] = useState<Scan | null>(null);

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

  if (openScan) {
    return <FindingsPage scan={openScan} onBack={() => setOpenScan(null)} />;
  }

  return (
    <main className="container">
      <header className="header">
        <h1>SecureCode Sentinel</h1>
        <button onClick={handleRunScan} disabled={starting || anyRunning}>
          {starting || anyRunning ? "Scanning..." : "Run scan"}
        </button>
      </header>

      {error && <p className="error">{error}</p>}

      <h2>Scan history</h2>
      <p className="muted">Click a finished scan to see its findings.</p>
      <table>
        <thead>
          <tr>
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
              <td colSpan={7}>No scans yet. Click "Run scan".</td>
            </tr>
          )}
        </tbody>
      </table>
    </main>
  );
}