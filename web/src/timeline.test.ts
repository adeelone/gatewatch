import { describe, expect, it } from "vitest";
import { layoutTimeline } from "./timeline";
import type { Evidence } from "./types";

const ev = (id: string, ts: string | null, type: string): Evidence => ({
  position: 0,
  event_id: id,
  ts,
  src_ip: "1.1.1.1",
  country: null,
  event_type: type,
  outcome: "failure",
  reason: null,
  device_id: null,
  bytes_out: null,
  purged: ts === null,
});

describe("layoutTimeline", () => {
  it("spreads events across the width in time order", () => {
    const { dots } = layoutTimeline(
      [
        ev("a", "2026-01-01T00:00:00Z", "login_attempt"),
        ev("b", "2026-01-01T00:05:00Z", "login_attempt"),
        ev("c", "2026-01-01T00:10:00Z", "data_export"),
      ],
      100,
    );
    expect(dots.map((d) => d.x)).toEqual([0, 50, 100]);
    expect(dots[2].row).toBeGreaterThan(dots[0].row);
  });

  it("handles a single event and purged events without crashing", () => {
    expect(layoutTimeline([ev("a", "2026-01-01T00:00:00Z", "login_attempt")], 100).dots[0].x).toBe(0);
    expect(layoutTimeline([ev("a", null, "login_attempt")], 100).dots).toEqual([]);
    expect(layoutTimeline([], 100).dots).toEqual([]);
  });
});
