import type { CompareResult, Finding, FindingStatus, Scan, AiReview} from "./types";


const BASE = "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail ?? `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const listScans = () => request<Scan[]>("/api/scans");

export const startScan = (target = "sample_vuln") =>
  request<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ target }) });

export const listFindings = (params: Record<string, string>) =>
  request<{ total: number; items: Finding[] }>(
    `/api/findings?${new URLSearchParams(params).toString()}`
  );
  export const updateFindingStatus = (id: number, status: FindingStatus) =>
  request<Finding>(`/api/findings/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
  export const compareScans = (scanId: string, baselineId: string) =>
  request<CompareResult>(`/api/scans/${scanId}/compare/${baselineId}`);
  export const getAiReview = async (id: number): Promise<AiReview | null> => {
  const res = await fetch(`${BASE}/api/findings/${id}/ai-review`);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Request failed (${res.status})`);
  return res.json() as Promise<AiReview>;
};

export const createAiReview = (id: number) =>
  request<AiReview>(`/api/findings/${id}/ai-review`, { method: "POST" });