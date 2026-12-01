import { useState } from "react";

export default function KeyGate({ onKey }: { onKey: (k: string) => void }) {
  const [value, setValue] = useState("");
  return (
    <main className="gate">
      <h1>Gatewatch</h1>
      <p className="note">Simulated data only. Paste an API key to continue.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (value.trim()) onKey(value.trim());
        }}
      >
        <label htmlFor="key">API key</label>
        <input
          id="key"
          type="password"
          autoComplete="off"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="gw.xxxxxxxx.…"
        />
        <button type="submit">Continue</button>
      </form>
      <p className="hint">
        The key stays in this tab&apos;s memory. It is never stored and is gone on reload.
      </p>
    </main>
  );
}
