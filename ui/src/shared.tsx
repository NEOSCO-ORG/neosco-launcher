import logo from "./assets/logo.png";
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
