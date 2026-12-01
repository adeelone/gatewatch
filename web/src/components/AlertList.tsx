import { useCallback, useEffect, useState } from "react";
import type { ApiClient } from "../api";
import type { AlertPage, Severity, Status } from "../types";

const PAGE = 15;

export default function AlertList(props: {
  client: ApiClient;
  selected: number | null;
  onSelect: (id: number) => void;
  refreshToken: number;
}) {
  const { client, selected, onSelect, refreshToken } = props;
  const [severity, setSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState<Status | "">("");
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<AlertPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(true);

  const load = useCallback(() => {
    client
      .listAlerts({ severity, status, limit: PAGE, offset })
      .then((p) => {
        setPage(p);
        setError(null);
      })
      .catch((e: Error) => setError(e.message));
  }, [client, severity, status, offset, refreshToken]);

  useEffect(load, [load]);
  useEffect(() => {
    if (!live) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [live, load]);

  return (
    <section className="panel" aria-labelledby="alerts-h">
      <h2 id="alerts-h">Alerts</h2>
      <div className="filters">
        <label>
          Severity
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as Severity | "");
              setOffset(0);
            }}
          >
            <option value="">all</option>
            {["critical", "high", "medium", "low"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label>
          Status
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as Status | "");
              setOffset(0);
            }}
          >
            <option value="">all</option>
            {["open", "acked", "closed"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label className="inline">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          Refresh every 5 s
        </label>
      </div>
      {error && <p className="error">{error}</p>}
      <table>
        <thead>
          <tr>
            <th>Last event</th>
            <th>Severity</th>
            <th>Rule</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {page?.items.map((a) => (
            <tr
              key={a.id}
              className={a.id === selected ? "selected" : ""}
              onClick={() => onSelect(a.id)}
            >
              <td>{new Date(a.last_event_ts).toISOString().replace("T", " ").slice(0, 19)}</td>
              <td>
                <span className={`badge sev-${a.severity}`}>{a.severity}</span>
              </td>
              <td>
                <button className="link" onClick={() => onSelect(a.id)}>
                  {a.rule_id}
                </button>
                <div className="sub">{a.attack_id}</div>
              </td>
              <td>{a.status}</td>
            </tr>
          ))}
          {page && page.items.length === 0 && (
            <tr>
              <td colSpan={4} className="empty">
                No alerts match.
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {page && (
        <div className="pager">
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
            Previous
          </button>
          <span>
            {page.total === 0 ? 0 : offset + 1}–{Math.min(offset + PAGE, page.total)} of{" "}
            {page.total}
          </span>
          <button disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>
            Next
          </button>
        </div>
      )}
    </section>
  );
}
