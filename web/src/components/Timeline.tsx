import type { Evidence } from "../types";
import { ROWS, layoutTimeline } from "../timeline";

const W = 520;
const LEFT = 120;
const ROW_H = 26;

export default function Timeline({ evidence }: { evidence: Evidence[] }) {
  const { dots, startMs, endMs } = layoutTimeline(evidence, W);
  const purged = evidence.filter((e) => e.purged).length;
  if (dots.length === 0) {
    return <p className="empty">Evidence events were removed by the 30-day retention job.</p>;
  }
  const height = ROWS.length * ROW_H + 24;
  const fmt = (ms: number) => new Date(ms).toISOString().slice(11, 19);
  return (
    <div>
      <svg
        role="img"
        aria-label="Evidence events on a timeline"
        viewBox={`0 0 ${LEFT + W + 20} ${height}`}
        className="timeline"
      >
        {ROWS.map((r, i) => (
          <g key={r}>
            <text x={0} y={i * ROW_H + 17} className="axis">
              {r}
            </text>
            <line x1={LEFT} x2={LEFT + W} y1={i * ROW_H + 13} y2={i * ROW_H + 13} className="grid" />
          </g>
        ))}
        {dots.map((d) => (
          <circle
            key={d.id}
            cx={LEFT + d.x}
            cy={d.row * ROW_H + 13}
            r={4}
            className={`dot out-${d.outcome}`}
          >
            <title>{d.label}</title>
          </circle>
        ))}
        <text x={LEFT} y={height - 4} className="axis">
          {fmt(startMs)}
        </text>
        <text x={LEFT + W} y={height - 4} textAnchor="end" className="axis">
          {fmt(endMs)} UTC
        </text>
      </svg>
      {purged > 0 && <p className="sub">{purged} evidence events were purged by retention.</p>}
    </div>
  );
}
