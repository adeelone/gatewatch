import type { AlertDetailData, AlertPage, EvalRun, Severity, Status } from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Talks to the Gatewatch API. The key lives only in this object, which lives in React state. */
export class ApiClient {
  constructor(private readonly key: string) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await fetch(path, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.key}`,
        "Content-Type": "application/json",
      },
    });
    if (!res.ok) {
      let detail = res.statusText;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        /* keep the status text */
      }
      throw new ApiError(res.status, detail);
    }
    return (await res.json()) as T;
  }

  listAlerts(p: { severity?: Severity | ""; status?: Status | ""; limit: number; offset: number }) {
    const q = new URLSearchParams({ limit: String(p.limit), offset: String(p.offset) });
    if (p.severity) q.set("severity", p.severity);
    if (p.status) q.set("status", p.status);
    return this.request<AlertPage>(`/v1/alerts?${q}`);
  }

  getAlert(id: number) {
    return this.request<AlertDetailData>(`/v1/alerts/${id}`);
  }

  triage(id: number, status: "acked" | "closed") {
    return this.request<{ id: number; status: Status }>(`/v1/alerts/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
  }

  latestEval() {
    return this.request<EvalRun>("/v1/eval/runs/latest");
  }

  replayDemo() {
    return this.request<{ accepted: number }>("/v1/demo/replay", { method: "POST" });
  }
}
