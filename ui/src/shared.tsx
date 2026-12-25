import { Component, useEffect, useRef, useState, type ReactNode } from "react";
import logo from "./assets/logo.png";

type BoundaryProps = {
  children: ReactNode;
  resetKey?: string;
};
type BoundaryState = {
  error: Error | null;
};

export class ErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  state: BoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  componentDidUpdate(prev: BoundaryProps) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  render() {
    if (this.state.error) {
      return (
        <section className="panel" role="alert">
          <h1>Something went wrong</h1>
          <p>
            This view encountered an unexpected error. Reload or try a different
            section.
          </p>
          <div className="actions">
            <button
              type="button"
              className="primary"
              onClick={() => this.setState({ error: null })}
            >
              Try again
            </button>
            <button type="button" onClick={() => location.reload()}>
              Reload page
            </button>
          </div>
        </section>
      );
    }
    return this.props.children;
  }
}

export function Brand() {
  return (
    <div className="brand">
      <img src={logo} alt="Neosco Launcher logo" width={27} height={27} />
      Neosco <span>Launcher</span>
    </div>
  );
}
export function Local() {
  return (
    <span className="local">
      <i />
      Local only
    </span>
  );
}
export function Feedback({ error }: { error: Error | null }) {
  return (
    error && (
      <p className="error" role="alert">
        {error.message}
      </p>
    )
  );
}

// Keep long pages navigable without hiding sections or resetting a form.
export function JumpTo({ sections }: { sections: Record<string, string> }) {
  return (
    <div className="jump-links" role="navigation" aria-label="On this page">
      <span>Jump to</span>
      {Object.entries(sections).map(([id, label]) => (
        <button
          type="button"
          key={id}
          onClick={() => {
            const target = document.getElementById(id);
            target?.focus({ preventScroll: true });
            target?.scrollIntoView({ block: "start" });
          }}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

type LiveUpdateControlProps = {
  paused: boolean;
  onToggle: () => void;
  onRefresh: () => void | Promise<unknown>;
  refreshing?: boolean;
  pending?: number;
  updatedAt?: number;
};

export function LiveUpdateControl({
  paused,
  onToggle,
  onRefresh,
  refreshing = false,
  pending = 0,
  updatedAt,
}: LiveUpdateControlProps) {
  const [announcement, setAnnouncement] = useState("");
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const formatTime = (timestamp: number) =>
    new Date(timestamp).toLocaleTimeString();

  const statusParts = [paused ? "Paused" : "Live"];
  if (paused && pending > 0) {
    statusParts.push(
      `${pending} ${pending === 1 ? "new event" : "new events"}`,
    );
  }
  if (updatedAt && updatedAt > 0) {
    statusParts.push(`Updated ${formatTime(updatedAt)}`);
  }

  const handleToggle = () => {
    const resuming = paused;
    const flushed = pending;
    onToggle();
    if (resuming) {
      setAnnouncement(
        flushed > 0
          ? `Updates resumed. ${flushed} buffered ${flushed === 1 ? "event" : "events"} shown.`
          : "Updates resumed.",
      );
    } else {
      setAnnouncement("Updates paused.");
    }
  };

  const handleRefresh = () => {
    const flushed = pending;
    const announceRefreshed = () => {
      if (!mounted.current) return;
      setAnnouncement(
        flushed > 0
          ? `Refreshed. ${flushed} buffered ${flushed === 1 ? "event" : "events"} shown.`
          : `Updates refreshed at ${formatTime(Date.now())}.`,
      );
    };
    const result = onRefresh();
    if (result && typeof (result as Promise<unknown>).then === "function") {
      void (result as Promise<unknown>).then(announceRefreshed, () => {});
    } else {
      announceRefreshed();
    }
  };

  return (
    <div className="actions live-updates">
      <button type="button" aria-pressed={paused} onClick={handleToggle}>
        Pause updates
      </button>
      <button type="button" disabled={refreshing} onClick={handleRefresh}>
        Refresh
      </button>
      <span className="live-status">{statusParts.join(" · ")}</span>
      <span role="status" className="sr-only">
        {announcement}
      </span>
    </div>
  );
}
