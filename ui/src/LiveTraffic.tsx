import { useEffect, useRef, useState } from "react";
import { apiURL, queries } from "./api";
import { LiveUpdateControl } from "./shared";
type Entry = {
  id: number;
  at: number;
  environment: string;
  app: string;
  action: string;
  method?: string;
  path?: string;
  host?: string;
  status?: number;
  country?: string;
  stage?: string;
  source?: string;
  reason: string;
  client?: string;
  address?: string;
  matches?: { id: string; score: number; target?: string }[];
  score?: number;
  threshold?: number;
};
type Batch = {
  reset: boolean;
  events: Entry[];
  counts: Record<string, number>;
};
type Buffer = {
  reset: boolean;
  events: Entry[];
  counts: Record<string, number> | null;
};
const emptyBuffer = (): Buffer => ({ reset: false, events: [], counts: null });

export function LiveTraffic() {
  const [rows, update] = useState<Entry[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [status, change] = useState("Connecting");
  const [filter, select] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const pausedRef = useRef(false);
  const bufferRef = useRef<Buffer>(emptyBuffer());

  const flush = () => {
    const buffered = bufferRef.current;
    bufferRef.current = emptyBuffer();
    setPending(0);
    if (buffered.counts !== null) {
      setCounts(buffered.counts);
    }
    if (buffered.reset || buffered.events.length > 0) {
      update((previous) =>
        [...(buffered.reset ? [] : previous), ...buffered.events].slice(-2000),
      );
    }
  };

  const togglePause = () => {
    const next = !pausedRef.current;
    pausedRef.current = next;
    setPaused(next);
    if (!next) {
      flush();
    }
  };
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
        bufferRef.current = emptyBuffer();
        setPending(0);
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
      const incoming = Array.isArray(batch.events) ? batch.events : [];
      if (pausedRef.current) {
        if (batch.reset) {
          bufferRef.current = {
            reset: true,
            events: incoming.slice(-2000),
            counts: batch.counts ?? {},
          };
        } else {
          bufferRef.current = {
            reset: bufferRef.current.reset,
            events: [...bufferRef.current.events, ...incoming].slice(-2000),
            counts: batch.counts ?? bufferRef.current.counts,
          };
        }
        setPending(bufferRef.current.events.length);
        return;
      }
      setCounts(batch.counts ?? {});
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
      <LiveUpdateControl
        paused={paused}
        onToggle={togglePause}
        onRefresh={flush}
        pending={pending}
      />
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
            {row.status ? ` · ${row.status}` : ""}
          </strong>
          {(row.method || row.path || row.host) && (
            <span>
              {[[row.method, row.path].filter(Boolean).join(" "), row.host]
                .filter(Boolean)
                .join(" · ")}
            </span>
          )}
          <span>
            {new Date(row.at).toLocaleString()} ·{" "}
            {row.address ?? row.client ?? "Unknown peer"}
            {row.country ? ` · ${row.country}` : ""}
          </span>
          {row.stage && (
            <span>
              Stage · {row.stage} · {row.source === "*" ? "Global" : row.source}
            </span>
          )}
          {row.matches ? (
            <span>
              {row.reason} · Score {row.score} of {row.threshold} ·{" "}
              {row.matches
                .map(
                  (m) =>
                    m.id +
                    " +" +
                    m.score +
                    (m.target ? " (" + m.target + ")" : ""),
                )
                .join(", ")}
            </span>
          ) : (
            row.reason !== "allowed" && <span>{row.reason}</span>
          )}
        </article>
      ))}
    </section>
  );
}
