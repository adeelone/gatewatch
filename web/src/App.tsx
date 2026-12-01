import { useMemo, useState } from "react";
import { ApiClient } from "./api";
import AlertDetail from "./components/AlertDetail";
import AlertList from "./components/AlertList";
import KeyGate from "./components/KeyGate";
import Scoreboard from "./components/Scoreboard";

export default function App() {
  // The API key is kept in memory only: no localStorage, no cookies. A reload asks again.
  const [key, setKey] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [refresh, setRefresh] = useState(0);
  const client = useMemo(() => (key ? new ApiClient(key) : null), [key]);

  if (!client) return <KeyGate onKey={setKey} />;

  return (
    <main>
      <header className="top">
        <h1>Gatewatch</h1>
        <p className="note">
          Every alert and every number here comes from simulated login traffic, not real users.
        </p>
        <button className="link" onClick={() => setKey(null)}>
          Forget key
        </button>
      </header>
      <div className="grid">
        <AlertList
          client={client}
          selected={selected}
          onSelect={setSelected}
          refreshToken={refresh}
        />
        <AlertDetail
          client={client}
          alertId={selected}
          onChanged={() => setRefresh((n) => n + 1)}
        />
        <Scoreboard client={client} onReplay={() => setRefresh((n) => n + 1)} />
      </div>
    </main>
  );
}
