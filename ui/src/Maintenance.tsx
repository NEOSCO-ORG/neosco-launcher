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
  onlyApp?: string;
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
export function Maintenance({
  session,
  environment,
  apps,
  windows,
  onlyApp,
}: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const [entire, choose] = useState(true);
  const all = !onlyApp && entire;
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const from = new Date(start).getTime();
  const until = new Date(end).getTime();
  const scope = selected.filter((key) => apps.some((app) => app.key === key));
  const now = Date.now() / 1000;
  const minutes = Math.ceil((until - Math.max(from, now * 1000)) / 60000);
  const problem =
    !start || !end
      ? "Choose both times."
      : until <= from
        ? "The end must be later than the start."
        : until <= now * 1000
          ? "Choose an end time in the future."
          : !all && !onlyApp && !scope.length
            ? "Select at least one application or choose the entire environment."
            : "";
  const admin = session.global || session.roles[environment] === "admin";
  const operator = admin || session.roles[environment] === "operator";
  const submit = useMutation({
    mutationFn: (input: FormData | { action: string; id: string }) => {
      const payload =
        input instanceof FormData
          ? {
              action: "schedule",
              all,
              apps: onlyApp ? [onlyApp] : input.getAll("apps"),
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
            setSelected([]);
            const now = new Date();
            setStart(local(now));
            setEnd(local(new Date(now.getTime() + 3600000)));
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
              value={start}
              onChange={(e) => setStart(e.target.value)}
            />
          </label>
          <label>
            Window ends
            <input
              type="datetime-local"
              name="end"
              required
              value={end}
              min={start}
              onChange={(e) => setEnd(e.target.value)}
            />
          </label>
          {onlyApp ? (
            <p>
              Only{" "}
              <strong>
                {environment}/{onlyApp}
              </strong>{" "}
              will stop serving requests during this window.
            </p>
          ) : (
            <label className="toggle">
              <input
                type="checkbox"
                checked={all}
                onChange={(e) => choose(e.target.checked)}
              />
              Entire environment
            </label>
          )}
          {!all &&
            !onlyApp &&
            apps.map((a) => (
              <label className="toggle" key={a.key}>
                <input
                  type="checkbox"
                  name="apps"
                  value={a.key}
                  checked={scope.includes(a.key)}
                  onChange={(e) =>
                    setSelected(
                      e.target.checked
                        ? [...scope, a.key]
                        : scope.filter((v) => v !== a.key),
                    )
                  }
                />
                {a.key}
              </label>
            ))}
          <p>
            Traffic reopens after the window ends and the application passes its
            readiness check. Independent holds remain in effect.
          </p>
          {problem ? (
            <p className="error" role="alert">
              {problem}
            </p>
          ) : (
            <p className="hint" role="status">
              {from <= now * 1000
                ? "Starts immediately"
                : "Scheduled for later"}{" "}
              · {minutes.toLocaleString()}{" "}
              {minutes === 1 ? "minute" : "minutes"}
              {!onlyApp &&
                " · " +
                  (all
                    ? "All applications in " + environment
                    : scope.join(", "))}
            </p>
          )}
          <Feedback error={submit.error} />
          <button className="primary" disabled={submit.isPending || !!problem}>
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
