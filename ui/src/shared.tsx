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
