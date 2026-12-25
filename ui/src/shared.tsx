import { Component, type ReactNode } from "react";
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

export function StatusRegion({
  children,
  visuallyHidden = false,
  className,
}: {
  children?: ReactNode;
  visuallyHidden?: boolean;
  className?: string;
}) {
  const empty =
    children === undefined ||
    children === null ||
    children === false ||
    children === "";
  const classes = [visuallyHidden || empty ? "sr-only" : "", className]
    .filter(Boolean)
    .join(" ");
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className={classes || undefined}
    >
      {children}
    </div>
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
