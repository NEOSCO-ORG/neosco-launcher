export function Brand() {
  return (
    <div className="brand">
      <svg viewBox="0 0 36 36" width="34" height="34" aria-hidden="true">
        <rect width="36" height="36" rx="10" fill="#255be4" />
        <path
          d="M9 26V10l18 16V10"
          stroke="white"
          strokeWidth="4.3"
          strokeLinecap="round"
          strokeLinejoin="round"
          fill="none"
        />
      </svg>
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
