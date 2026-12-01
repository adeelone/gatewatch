import { useCallback, useEffect, useState } from "react";
import type { ApiClient } from "../api";
import type { EvalRun } from "../types";

const pct = (x: number | null) => (x === null ? "n/a" : x.toFixed(2));

export default function Scoreboard({
  client,
  onReplay,
}: {
  client: ApiClient;
  onReplay: () => void;
}) {
  const [run, setRun] = useState<EvalRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [replayMsg, setReplayMsg] = useState<string | null>(null);

  useEffect(() => {
    client
      .latestEval()
      .then(setRun)
      .catch((e: Error) => setError(e.message));
  }, [client]);

  const replay = useCallback(() => {
    setReplayMsg(null);
    client
      .replayDemo()
      .then((r) => {
        setReplayMsg(`Queued ${r.accepted} simulated events. A new alert should appear shortly.`);
        // give the worker a moment, then ask the alert list to reload
        setTimeout(onReplay, 1500);
        setTimeout(onReplay, 4000);
      })
      .catch((e: Error) => setReplayMsg(e.message));
  }, [client, onReplay]);

  return (
    <section className="panel wide" aria-labelledby="score-h">
      <h2 id="score-h">Rule scoreboard</h2>
      {error && <p className="error">{error} (the scoreboard needs an admin key and a finished run)</p>}
      {run && (
        <>
          <p className="sub">
            Run {run.id}, seeds: {run.seed_set}, simulator {run.sim_version}, commit {run.git_sha}.
            Simulated data.
          </p>
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>Evasion recall</th>
                <th>False alerts/day</th>
                <th>TTD p50 (s)</th>
                <th>TTD p95 (s)</th>
              </tr>
            </thead>
            <tbody>
              {run.results.map((r) => (
                <tr key={r.rule_id}>
                  <td>{r.rule_id}</td>
                  <td>{pct(r.precision)}</td>
                  <td>{pct(r.recall)}</td>
                  <td>{pct(r.evasion_recall)}</td>
                  <td>{r.fp_per_day === null ? "n/a" : r.fp_per_day.toFixed(2)}</td>
                  <td>{r.ttd_p50_s === null ? "n/a" : Math.round(r.ttd_p50_s)}</td>
                  <td>{r.ttd_p95_s === null ? "n/a" : Math.round(r.ttd_p95_s)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <div className="actions">
        <button onClick={replay}>Replay a credential-stuffing episode</button>
        {replayMsg && <span className="sub">{replayMsg}</span>}
      </div>
    </section>
  );
}
