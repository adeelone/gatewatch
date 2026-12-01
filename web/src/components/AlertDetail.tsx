import { useEffect, useState } from "react";
import type { ApiClient } from "../api";
import type { AlertDetailData } from "../types";
import Timeline from "./Timeline";

export default function AlertDetail(props: {
  client: ApiClient;
  alertId: number | null;
  onChanged: () => void;
}) {
  const { client, alertId, onChanged } = props;
  const [alert, setAlert] = useState<AlertDetailData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setAlert(null);
    setError(null);
    if (alertId === null) return;
    client
      .getAlert(alertId)
      .then(setAlert)
      .catch((e: Error) => setError(e.message));
  }, [client, alertId]);

  const triage = (status: "acked" | "closed") => {
    if (alertId === null) return;
    client
      .triage(alertId, status)
      .then(() => {
        setAlert((a) => (a ? { ...a, status } : a));
        onChanged();
      })
      .catch((e: Error) => setError(e.message));
  };

  return (
    <section className="panel" aria-labelledby="detail-h">
      <h2 id="detail-h">Alert detail</h2>
      {alertId === null && <p className="empty">Select an alert to see its evidence.</p>}
      {error && <p className="error">{error}</p>}
      {alert && (
        <>
          <dl>
            <dt>Rule</dt>
            <dd>
              {alert.rule_id} v{alert.rule_version} ({alert.attack_id})
            </dd>
            <dt>Severity</dt>
            <dd>
              <span className={`badge sev-${alert.severity}`}>{alert.severity}</span>
            </dd>
            <dt>Entity</dt>
            <dd className="mono">{alert.entity_key}</dd>
            <dt>Status</dt>
            <dd>{alert.status}</dd>
          </dl>
          <div className="actions">
            <button disabled={alert.status !== "open"} onClick={() => triage("acked")}>
              Acknowledge
            </button>
            <button disabled={alert.status === "closed"} onClick={() => triage("closed")}>
              Close
            </button>
          </div>
          <h3>Evidence timeline ({alert.evidence.length} events)</h3>
          <Timeline evidence={alert.evidence} />
        </>
      )}
    </section>
  );
}
