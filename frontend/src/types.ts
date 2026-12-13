export type Severity = "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type FindingStatus = "OPEN" | "FIXED" | "FALSE_POSITIVE" | "ACCEPTED_RISK";

export interface Scan {
  id: string;
  target: string;
  status: "running" | "completed" | "partial" | "failed";
  errors: Record<string, string>;
  created_at: string;
  finished_at: string | null;
  finding_count: number;
  severity_counts: Partial<Record<Severity, number>>;
}

export interface Finding {
  id: number;
  scan_id: string;
  scanner: string;
  rule_id: string;
  severity: Severity;
  file: string;
  line: number | null;
  title: string;
  message: string;
  evidence: string;
  status: FindingStatus;
}
export interface CompareResult {
  scan_id: string;
  baseline_id: string;
  summary: { new: number; resolved: number; still_open: number };
  new: Finding[];
  resolved: Finding[];
  still_open: Finding[];
}