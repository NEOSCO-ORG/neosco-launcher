import { useEffect, useState } from "react";
import { apiURL, queries } from "./api";
type Entry = {
  id: number;
  at: number;
  environment: string;
  app: string;
  action: string;
  stage?: string;
  source?: string;
  reason: string;
  client?: string;
  address?: string;
  matches?: { id: string; score: number }[];
  score?: number;
  threshold?: number;
};
type Batch = {
  reset: boolean;
  events: Entry[];
  counts: Record<string, number>;
};
export function LiveTraffic() {
  const [rows, update] = useState<Entry[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [status, change] = useState("Connecting");
  const [filter, select] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const stream = new EventSource(apiURL("traffic/events"));
    stream.onopen = () => change("Connected");
    stream.onerror = () => {
      change(
        stream.readyState === EventSource.CLOSED
          ? "Stream closed"
          : "Reconnecting",
      );
      if (stream.readyState === EventSource.CLOSED) {
        update([]);
        setCounts({});
        void queries.invalidateQueries({ queryKey: ["session"] });
      }
    };
    stream.onmessage = (e) => {
      let batch: Partial<Batch>;
      try {
        batch = JSON.parse(e.data) as Partial<Batch>;
      } catch {
        return;
      }
      setCounts(batch.counts ?? {});
      const incoming = Array.isArray(batch.events) ? batch.events : [];
      update((previous) =>
        [...(batch.reset ? [] : previous), ...incoming].slice(-2000),
      );
    };
    return () => stream.close();
  }, [attempt]);
  const reconnect = () => {
    change("Connecting");
    setAttempt((n) => n + 1);
  };
  const visible = rows
    .filter((row) => !filter || row.action === filter)
    .slice(-100)
    .reverse();
  const closed = status === "Stream closed";
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Live traffic</h2>
        <span
          role="status"
          className={
            status === "Connected" ? "healthy" : closed ? "error" : "warning"
          }
        >
          {status}
        </span>
      </div>
      <p>
        Admission decisions from the last 2,000 requests on this launcher.
        Viewers see totals only. Client references rotate daily.
      </p>
      <div className="actions">
        {["", "allowed", "detected", "blocked"].map((k) => (
          <button key={k} aria-pressed={filter === k} onClick={() => select(k)}>
            {k || "All"} ·{" "}
            {k
              ? (counts[k] ?? 0)
              : Object.values(counts).reduce((a, b) => a + b, 0)}
          </button>
        ))}
      </div>
      {closed ? (
        <div className="error query-error" role="alert">
          <p>
            Live traffic stream closed. Reconnect to resume real-time admission
            events.
          </p>
          <button type="button" onClick={reconnect}>
            Reconnect
          </button>
        </div>
      ) : status === "Connecting" && visible.length === 0 ? (
        <p className="query-status" role="status" aria-busy="true">
          Connecting to live traffic stream…
        </p>
      ) : visible.length === 0 ? (
        <p>No matching events visible.</p>
      ) : (
        <p>Showing the latest {visible.length} matching events.</p>
      )}
      {visible.map((row) => (
        <article className="release" key={row.id}>
          <strong>
            {row.environment}/{row.app} · {row.action}
          </strong>
          <span>
            {new Date(row.at).toLocaleString()} ·{" "}
            {row.address ?? row.client ?? "Unknown peer"}
          </span>
          {row.stage && (
            <span>
              Stage · {row.stage} · {row.source === "*" ? "Global" : row.source}
            </span>
          )}
          {row.matches ? (
            <span>
              {row.reason} · Score {row.score} of {row.threshold} ·{" "}
              {row.matches.map((m) => m.id + " +" + m.score).join(", ")}
            </span>
          ) : (
            row.reason !== "allowed" && <span>{row.reason}</span>
          )}
        </article>
      ))}
    </section>
  );
}
