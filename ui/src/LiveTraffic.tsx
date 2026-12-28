import { useCallback, useRef, useState } from "react";
import { useSSEStream, type SSEMessage, type SSEStreamStatus } from "./events";
import { FilteredEmptyState, LiveUpdateControl } from "./shared";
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

const statusLabels: Record<SSEStreamStatus, string> = {
  connecting: "Connecting",
  connected: "Connected",
  reconnecting: "Reconnecting",
  offline: "Offline",
  unauthorized: "Session expired",
};

export function LiveTraffic() {
  const [rows, update] = useState<Entry[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [filter, select] = useState("");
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

  const handleMessage = useCallback((message: SSEMessage) => {
    let batch: Partial<Batch>;
    try {
      batch = JSON.parse(message.data) as Partial<Batch>;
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
  }, []);

  const stream = useSSEStream({
    route: "traffic/events",
    initialStatus: "connecting",
    silentCleanEnd: true,
    onMessage: handleMessage,
  });

  const visible = rows
    .filter((row) => !filter || row.action === filter)
    .slice(-100)
    .reverse();
  const degraded =
    stream.status === "reconnecting" ||
    stream.status === "offline" ||
    stream.status === "unauthorized";
  const badgeClass =
    stream.status === "connected"
      ? "healthy"
      : stream.status === "offline" || stream.status === "unauthorized"
        ? "error"
        : "warning";

  return (
    <section className="site">
      <div className="titlebar">
        <h2>Live traffic</h2>
        <span role="status" className={badgeClass}>
          {statusLabels[stream.status]}
        </span>
      </div>
      <LiveUpdateControl
        mode="stream"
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
      {degraded && (
        <div
          className={
            "connection-banner " +
            (stream.status === "reconnecting" ? "warning" : "error")
          }
          role={stream.status === "reconnecting" ? "status" : "alert"}
        >
          <strong>
            {stream.status === "unauthorized"
              ? "Session expired"
              : stream.status === "offline"
                ? "Offline"
                : "Reconnecting"}
          </strong>
          <span>
            {stream.status === "unauthorized"
              ? "Sign in again or retry to restore live traffic updates. Displayed events may be stale."
              : stream.status === "offline"
                ? "Live traffic stream is offline. Displayed events may be stale."
                : `Live traffic stream interrupted. Retrying in ${Math.round(stream.backoffMs / 1000)}s. Displayed events may be stale.`}
            {stream.lastConnectedAt
              ? " Last live update " +
                new Date(stream.lastConnectedAt).toLocaleTimeString() +
                "."
              : ""}
          </span>
          <button type="button" onClick={stream.reconnect}>
            Reconnect
          </button>
        </div>
      )}
      {stream.status === "connecting" && visible.length === 0 ? (
        <p className="query-status" role="status" aria-busy="true">
          Connecting to live traffic stream…
        </p>
      ) : visible.length === 0 && (!degraded || rows.length > 0) ? (
        <FilteredEmptyState
          totalCount={rows.length}
          hasActiveFilter={filter !== ""}
          emptyMessage="No admission events recorded yet."
          filteredMessage={`No ${filter} events in the current window. ${rows.length} ${rows.length === 1 ? "event is" : "events are"} hidden by the active filter.`}
          clearLabel="Clear filter"
          onClear={() => select("")}
        />
      ) : visible.length > 0 ? (
        <p>Showing the latest {visible.length} matching events.</p>
      ) : null}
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
