import type { Evidence } from "./types";

export interface Dot {
  id: string;
  x: number;
  row: number;
  label: string;
  outcome: string;
}

export const ROWS = ["login_attempt", "mfa_challenge", "password_change", "mfa_change", "data_export"];

/** Place evidence events on a time axis: x by time (0..width), one row per event type. */
export function layoutTimeline(
  events: Evidence[],
  width: number,
): { dots: Dot[]; startMs: number; endMs: number } {
  const timed = events.filter((e) => e.ts !== null);
  if (timed.length === 0) return { dots: [], startMs: 0, endMs: 0 };
  const times = timed.map((e) => new Date(e.ts as string).getTime());
  const startMs = Math.min(...times);
  const endMs = Math.max(...times);
  const span = Math.max(endMs - startMs, 1);
  const dots = timed.map((e, i) => ({
    id: e.event_id,
    x: ((times[i] - startMs) / span) * width,
    row: Math.max(ROWS.indexOf(e.event_type ?? ""), 0),
    label: `${e.event_type} ${e.outcome} from ${e.src_ip ?? "?"} at ${e.ts}`,
    outcome: e.outcome ?? "unknown",
  }));
  return { dots, startMs, endMs };
}
