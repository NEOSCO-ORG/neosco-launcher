import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";
export type WindowEntry = {
  id: string;
  app: string;
  starts: number;
  ends: number;
  waiting: boolean;
};
type Props = {
  session: Session;
  environment: string;
  apps: { key: string }[];
  windows: WindowEntry[];
};
function local(value: Date) {
  return new Date(value.getTime() - value.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
function instant(raw: string) {
  const value = new Date(raw);
  if (!Number.isFinite(value.getTime()) || local(value) !== raw)
    throw new Error("Choose a valid local time.");
  return value.getTime() / 1000;
}
export function Maintenance({ session, environment, apps, windows }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const [all, choose] = useState(true);
  const admin = session.global || session.roles[environment] === "admin";
  const operator = admin || session.roles[environment] === "operator";
  const now = Date.now() / 1000;
  const submit = useMutation({
    mutationFn: (input: FormData | { action: string; id: string }) => {
      const payload =
        input instanceof FormData
          ? {
              action: "schedule",
              all,
              apps: input.getAll("apps"),
              starts: instant(String(input.get("start"))),
              ends: instant(String(input.get("end"))),
            }
          : input;
      return api(
        "environments/" + environment + "/maintenance",
        payload,
        session.csrf,
      );
    },
    onSuccess: async () => {
      ref.current?.close();
      await queries.invalidateQueries({ queryKey: ["apps", environment] });
    },
  });
  return (
    <>
      {operator && (
        <button
          onClick={() => {
            submit.reset();
            choose(true);
            ref.current?.showModal();
          }}
        >
          Schedule downtime
        </button>
      )}
      <dialog
        ref={ref}
        aria-label="Schedule downtime"
        onClose={() => ref.current?.querySelector("form")?.reset()}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>Schedule downtime</h2>
            <button
              type="button"
              aria-label="Close"
              onClick={() => ref.current?.close()}
            >
              <X size={16} />
            </button>
          </div>
          <p>Local time · {Intl.DateTimeFormat().resolvedOptions().timeZone}</p>
          <label>
            Window starts
            <input
              type="datetime-local"
              name="start"
              required
              defaultValue={local(new Date())}
            />
          </label>
          <label>
            Window ends
            <input
              type="datetime-local"
              name="end"
              required
              defaultValue={local(new Date(Date.now() + 3600000))}
            />
          </label>
          <label className="toggle">
            <input
              type="checkbox"
              checked={all}
              onChange={(e) => choose(e.target.checked)}
            />
            Entire environment
          </label>
          {!all &&
            apps.map((a) => (
              <label className="toggle" key={a.key}>
                <input type="checkbox" name="apps" value={a.key} />
                {a.key}
              </label>
            ))}
          <p>
            Traffic reopens after the window ends and the application passes its
            readiness check. Independent holds remain in effect.
          </p>
          <Feedback error={submit.error} />
          <button className="primary" disabled={submit.isPending}>
            Schedule window
          </button>
        </form>
      </dialog>
      {submit.variables && !(submit.variables instanceof FormData) && (
        <Feedback error={submit.error} />
      )}
      {windows.map((w) => (
        <section className="release" key={w.id}>
          <strong>
            {w.app || "Entire environment"} ·{" "}
            {w.waiting
              ? "Waiting for readiness"
              : w.starts > now
                ? "Scheduled"
                : w.ends <= now
                  ? "Checking readiness"
                  : "Active now"}
          </strong>
          <span>
            {new Date(w.starts * 1000).toLocaleString()} –{" "}
            {new Date(w.ends * 1000).toLocaleString()}
          </span>
          <div className="actions">
            {operator && (
              <button
                disabled={submit.isPending}
                onClick={() => submit.mutate({ action: "cancel", id: w.id })}
              >
                Cancel window
              </button>
            )}
            {admin && w.starts <= now && (
              <button
                disabled={submit.isPending}
                onClick={() => {
                  if (
                    window.confirm(
                      "Remove this hold even if the application is unhealthy?",
                    )
                  )
                    submit.mutate({ action: "override", id: w.id });
                }}
              >
                Override readiness
              </button>
            )}
          </div>
        </section>
      ))}
    </>
  );
}
