import { GuidedInput, UsernameField } from "./FormFields";
import { useState, type SubmitEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import {
  ArrowRight,
  CircleCheck,
  Copy,
  Eye,
  EyeOff,
  Monitor,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { api, refreshSession, type Session } from "./api";
import { Brand, Local, Feedback, SkipLink, useDocumentTitle } from "./shared";
import { formatDocumentTitle } from "./navigation";
export const desktop = Boolean(
  (window as Window & { __NEOSCO_DESKTOP__?: boolean }).__NEOSCO_DESKTOP__,
);
function SetupCommand() {
  const command = "neosco-launcher setup-code";
  const [message, setMessage] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setMessage("Copied");
    } catch {
      setMessage("Select the command to copy it.");
    }
  }
  return (
    <div className="command">
      <span>Run in a second terminal using the same data directory</span>
      <div>
        <Terminal size={16} />
        <code>{command}</code>
        <button type="button" aria-label="Copy command" onClick={copy}>
          {message === "Copied" ? (
            <CircleCheck size={16} />
          ) : (
            <Copy size={16} />
          )}
        </button>
      </div>
      <small role="status">{message}</small>
    </div>
  );
}
export function SignIn({ session }: { session: Session }) {
  const setup = session.setupRequired;
  useDocumentTitle(
    formatDocumentTitle(setup ? "Set up your launcher" : "Sign in"),
  );
  const [show, setShow] = useState(false);
  const auth = useMutation({
    mutationFn: (body: object) => api(setup ? "setup" : "login", body),
    onSuccess: refreshSession,
  });
  function submit(e: SubmitEvent<HTMLFormElement>) {
    e.preventDefault();
    auth.mutate(Object.fromEntries(new FormData(e.currentTarget)));
  }
  return (
    <div className="welcome">
      <SkipLink />
      <header>
        <Brand />
        <Local />
      </header>
      <main className="welcome-content" id="main-content" tabIndex={-1}>
        <section className="intro">
          <div className="eyebrow">
            <Monitor size={16} /> Local administration
          </div>
          <h1>{setup ? "Set up your launcher" : "Welcome back"}</h1>
          <p>
            {setup
              ? "Create the first administrator account on this machine."
              : "Sign in to manage your local environments."}
          </p>
          <form onSubmit={submit}>
            {setup && (
              <>
                {desktop ? (
                  <p>
                    Paste the copied code below. To see it again, open Neosco
                    Launcher → Desktop Status and Service → Show setup code.
                  </p>
                ) : (
                  <SetupCommand />
                )}
                <label>
                  Setup code
                  <GuidedInput
                    title="Enter the setup code from the launcher."
                    name="setupCode"
                    required
                    autoComplete="one-time-code"
                    spellCheck={false}
                    placeholder={
                      desktop
                        ? "Paste your setup code"
                        : "Paste the code from your terminal"
                    }
                  />
                </label>
              </>
            )}
            <label>
              Username
              <UsernameField
                name="username"
                autoComplete="username"
                placeholder="Enter your username"
              />
            </label>
            <label>
              Password
              <span className="password">
                <GuidedInput
                  title={
                    setup
                      ? "Use at least 12 characters."
                      : "Enter your password."
                  }
                  aria-label="Password"
                  emptyMessage="Enter your password."
                  name="password"
                  type={show ? "text" : "password"}
                  required
                  minLength={setup ? 12 : 1}
                  autoComplete={setup ? "new-password" : "current-password"}
                  placeholder={
                    setup ? "At least 12 characters" : "Enter your password"
                  }
                />
                <button
                  type="button"
                  aria-label={show ? "Hide password" : "Show password"}
                  onClick={() => setShow(!show)}
                >
                  {show ? <EyeOff size={17} /> : <Eye size={17} />}
                </button>
              </span>
            </label>
            {!setup && (
              <label>
                Authenticator or recovery code
                <input
                  name="code"
                  autoComplete="one-time-code"
                  placeholder="Only if two-step sign-in is on"
                  spellCheck={false}
                />
              </label>
            )}
            <Feedback error={auth.error} />
            <button className="primary" disabled={auth.isPending}>
              {auth.isPending
                ? "Please wait…"
                : setup
                  ? "Create administrator"
                  : "Sign in"}
              <ArrowRight size={17} />
            </button>
          </form>
        </section>
        <aside className="visual">
          <div className="diagram" aria-hidden="true">
            <svg viewBox="0 0 440 330">
              <defs>
                <linearGradient id="face" x2="0" y2="1">
                  <stop className="diagram-face-start" />
                  <stop offset="1" className="diagram-face-end" />
                </linearGradient>
                <linearGradient id="top" x2="1" y2="1">
                  <stop className="diagram-top-start" />
                  <stop offset="1" className="diagram-top-end" />
                </linearGradient>
              </defs>
              <g
                className="diagram-grid"
                fill="none"
                strokeWidth="1.5"
                strokeDasharray="5 5"
              >
                <path d="M0 67L440 287M0 287L440 67M0 133L350 308M90 308L440 133" />
              </g>
              <path
                className="diagram-shadow"
                d="M220 119L402 210L220 301L38 210Z"
                opacity=".09"
              />
              {[210, 163, 116].map((y, i) => (
                <g key={y} transform={"translate(220 " + y + ")"}>
                  <path
                    d="M-130 0V22Q-130 28 -120 33L-8 89Q0 93 8 89L120 33Q130 28 130 22V0Z"
                    fill="url(#face)"
                  />
                  <path
                    className="diagram-side"
                    d="M0 67V91L120 33Q130 28 130 22V0Z"
                  />
                  <path
                    className={
                      i === 2 ? "diagram-cap" : "diagram-cap diagram-cap-layer"
                    }
                    d="M-124 -6L-10 -63Q0 -68 10 -63L124 -6Q136 0 124 6L10 63Q0 68 -10 63L-124 6Q-136 0 -124 -6"
                    fill={i === 2 ? "url(#top)" : undefined}
                    strokeWidth="1.4"
                  />
                  <circle
                    className="diagram-status"
                    cx="-106"
                    cy="24"
                    r="3.5"
                  />
                  <path
                    className="diagram-bar"
                    d="M-93 30l18 9"
                    strokeWidth="4"
                    strokeLinecap="round"
                  />
                  {[0, 1, 2, 3, 4].map((n) => (
                    <path
                      key={n}
                      className="diagram-vent"
                      d={"M" + (90 + n * 6) + " " + (30 - n * 3) + "v8"}
                      strokeWidth="2.5"
                    />
                  ))}
                </g>
              ))}
              <path
                className="diagram-accent"
                d="M169 117l36 -18 30 34 36 -18"
                fill="none"
                strokeWidth="12"
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            </svg>
          </div>
          <div className="caption">
            <ShieldCheck size={24} />
            <h2>Private to this machine</h2>
            <p>
              The console listens on loopback. Your settings stay in a local
              SQLite database.
            </p>
          </div>
        </aside>
      </main>
      <footer>
        Neosco Launcher <span>{session.version}</span>
      </footer>
    </div>
  );
}
