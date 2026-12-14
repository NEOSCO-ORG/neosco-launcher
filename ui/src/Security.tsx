import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

type Enrollment = { image: string; seed: string };
export function Security({ session }: { session: Session }) {
  const [pending, setPending] = useState<Enrollment>();
  const [codes, setCodes] = useState<string[]>();
  const action = pending ? "confirm" : session.totp ? "disable" : "start";
  const save = useMutation({
    gcTime: 0,
    mutationFn: async (fields: FormData) => {
      const body = Object.fromEntries(fields);
      if (action === "start") {
        setPending(await api<Enrollment>("totp/start", body, session.csrf));
        return;
      }
      const result = await api<{ codes: string[] | null }>(
        "totp/" + action,
        body,
        session.csrf,
      );
      setCodes(result.codes ?? undefined);
      setPending(undefined);
      await queries.invalidateQueries({ queryKey: ["session"] });
    },
  });
  return (
    <>
      <h1>Two-step sign-in</h1>
      {codes ? (
        <section>
          <h2>Save your recovery codes</h2>
          <p>
            Keep these codes offline. Each works once in place of an
            authenticator code. You cannot view them again.
          </p>
          <ul className="recovery">
            {codes.map((c) => (
              <li key={c}>
                <code>{c}</code>
              </li>
            ))}
          </ul>
          <button className="primary" onClick={() => setCodes(undefined)}>
            I saved my codes
          </button>
        </section>
      ) : (
        <form
          className="security"
          key={action}
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          {pending ? (
            <>
              <p>
                Scan this QR code or enter the key in your authenticator.
                Confirm within five minutes.
              </p>
              <img
                alt="Authenticator setup QR code"
                width="240"
                height="240"
                src={"data:image/png;base64," + pending.image}
              />
              <code>{pending.seed}</code>
            </>
          ) : (
            <>
              <p>
                {session.totp
                  ? "Enabled. Enter your password and a fresh code to turn it off."
                  : "Add a code from an authenticator app to your password."}
              </p>
              <label>
                Current password
                <input
                  name="password"
                  required
                  type="password"
                  autoComplete="current-password"
                />
              </label>
            </>
          )}
          {(session.totp || pending) && (
            <label>
              {pending
                ? "Authenticator code"
                : "Authenticator or recovery code"}
              <input
                name="code"
                required
                autoComplete="one-time-code"
                spellCheck="false"
              />
            </label>
          )}
          <Feedback error={save.error} />
          <button className="primary" disabled={save.isPending}>
            {pending
              ? "Confirm code"
              : session.totp
                ? "Turn off two-step sign-in"
                : "Set up authenticator"}
          </button>
          {pending && (
            <button
              type="button"
              disabled={save.isPending}
              onClick={() => {
                setPending(undefined);
                save.reset();
              }}
            >
              Cancel
            </button>
          )}
        </form>
      )}
    </>
  );
}
