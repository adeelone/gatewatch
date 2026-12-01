export type Severity = "low" | "medium" | "high" | "critical";
export type Status = "open" | "acked" | "closed";

export interface Alert {
  id: number;
  rule_id: string;
  rule_version: number;
  severity: Severity;
  attack_id: string;
  entity_key: string;
  first_event_ts: string;
  last_event_ts: string;
  status: Status;
  created_at: string;
}

export interface Evidence {
  position: number;
  event_id: string;
  ts: string | null;
  src_ip: string | null;
  country: string | null;
  event_type: string | null;
  outcome: string | null;
  reason: string | null;
  device_id: string | null;
  bytes_out: number | null;
  purged: boolean;
}

export interface AlertDetailData extends Alert {
  evidence: Evidence[];
}

export interface AlertPage {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface RuleResult {
  rule_id: string;
  episodes: number | null;
  precision: number | null;
  recall: number | null;
  evasion_recall: number | null;
  fp_per_day: number | null;
  ttd_p50_s: number | null;
  ttd_p95_s: number | null;
  crossfire: number | null;
}

export interface EvalRun {
  id: number;
  seed_set: string;
  status: string;
  git_sha: string;
  sim_version: string | null;
  results: RuleResult[];
}
