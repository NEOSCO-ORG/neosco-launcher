import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback, TargetNodeBadge } from "./shared";
import { ConfirmActionDialog } from "./ConfirmActionDialog";
import { ModalDialog } from "./ModalDialog";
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
  apps: {
    key: string;
    healthy: boolean;
    running: boolean;
    displayName?: string;
  }[];
  windows: WindowEntry[];
  onlyApp?: string;
};
function local(value: Date) {
  return new Date(value.getTime() - value.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
function instant(raw: string) {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(
    raw,
  );
  if (!match) throw new Error("Choose a valid local time.");
  const [, y, m, d, hh, mm, ss = "0"] = match;
  const year = Number(y);
  const month = Number(m) - 1;
  const day = Number(d);
  const hour = Number(hh);
  const minute = Number(mm);
  const second = Number(ss);
  const value = new Date(year, month, day, hour, minute, second);
  if (
    !Number.isFinite(value.getTime()) ||
    value.getFullYear() !== year ||
    value.getMonth() !== month ||
    value.getDate() !== day ||
    value.getHours() !== hour ||
    value.getMinutes() !== minute ||
    value.getSeconds() !== second
  )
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
  const override = useRef<HTMLDialogElement>(null);
  const [review, setReview] = useState("");
  const [cancelTarget, setCancelTarget] = useState<WindowEntry | null>(null);
  const reviewed = windows.find((w) => w.id === review);
  const [immediate, setImmediate] = useState(false);
  const [entire, choose] = useState(true);
  const all = !onlyApp && entire;
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const from = immediate ? Date.now() : new Date(start).getTime();
  const until = new Date(end).getTime();
  const scope = selected.filter((key) => apps.some((app) => app.key === key));
  const now = Date.now() / 1000;
  const minutes = Math.ceil((until - Math.max(from, now * 1000)) / 60000);
  const problem =
    (!immediate && !start) || !end
      ? "Choose both times."
      : !immediate && from <= Date.now()
        ? "Choose a future time or select Start now."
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
      const current = Math.floor(Date.now() / 1000);
      if (
        input instanceof FormData &&
        !immediate &&
        instant(String(input.get("start"))) <= current
      )
        throw new Error("Choose a future time or select Start now.");
      const payload =
        input instanceof FormData
          ? {
              action: "schedule",
              all,
              apps: onlyApp ? [onlyApp] : input.getAll("apps"),
              starts: immediate ? current : instant(String(input.get("start"))),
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
      await queries.invalidateQueries({ queryKey: ["apps", environment] });
      ref.current?.close();
      override.current?.close();
      setCancelTarget(null);
    },
  });
  const scheduleButton = useRef<HTMLButtonElement>(null);
  return (
    <>
      {operator && (
        <button
          ref={scheduleButton}
          onClick={() => {
            submit.reset();
            choose(true);
            setSelected([]);
            const now = new Date();
            setImmediate(false);
            setStart(local(new Date(now.getTime() + 3600000)));
            setEnd(local(new Date(now.getTime() + 7200000)));
            ref.current?.showModal();
          }}
        >
          Schedule downtime
        </button>
      )}
      <ModalDialog
        dialogRef={ref}
        preventCancel={submit.isPending}
        onClose={() => ref.current?.querySelector("form")?.reset()}
      >
        {({ titleId }) => (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submit.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>Schedule downtime</h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={submit.isPending}
                  onClick={() => ref.current?.close()}
                >
                  <X size={16} />
                </button>
              </div>
              <TargetNodeBadge />
            </div>
            <p>
              Local time · {Intl.DateTimeFormat().resolvedOptions().timeZone}
            </p>
            <fieldset className="field-group">
              <legend>When to start</legend>
              <label className="toggle">
                <input
                  type="radio"
                  name="when"
                  checked={!immediate}
                  onChange={() => setImmediate(false)}
                />
                Schedule for later
              </label>
              <label className="toggle">
                <input
                  type="radio"
                  name="when"
                  checked={immediate}
                  onChange={() => setImmediate(true)}
                />
                Start now
              </label>
            </fieldset>
            {!immediate && (
              <label>
                Window starts
                <input
                  type="datetime-local"
                  name="start"
                  required
                  min={local(new Date(Date.now() + 60000))}
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                />
              </label>
            )}
            <label>
              Window ends
              <input
                type="datetime-local"
                name="end"
                required
                value={end}
                min={immediate ? local(new Date(Date.now() + 60000)) : start}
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
              <fieldset className="field-group">
                <legend>Applications affected</legend>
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
              </fieldset>
            )}
            <p>
              Traffic reopens after the window ends and the application passes
              its readiness check. Independent holds remain in effect.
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
            <button
              className="primary"
              disabled={submit.isPending || !!problem}
            >
              {immediate
                ? "Start downtime now"
                : "Schedule window " +
                  (start ? new Date(from).toLocaleString() : "")}{" "}
              ·{" "}
              {onlyApp ||
                (all ? "All apps in " + environment : scope.join(", "))}
            </button>
          </form>
        )}
      </ModalDialog>
      {!cancelTarget &&
        submit.variables &&
        !(submit.variables instanceof FormData) && (
          <Feedback error={submit.error} />
        )}
      <ModalDialog
        dialogRef={override}
        described
        preventCancel={submit.isPending}
        fallbackFocusRef={scheduleButton}
      >
        {({ titleId, descriptionId }) => (
          <>
            {reviewed ? (
              <>
                <div className="dialog-header">
                  <h2 id={titleId}>Override readiness in {environment}?</h2>
                  <TargetNodeBadge />
                </div>
                <p>
                  {new Date(reviewed.starts * 1000).toLocaleString()} –{" "}
                  {new Date(reviewed.ends * 1000).toLocaleString()}
                </p>
                {apps
                  .filter((a) => !reviewed.app || reviewed.app === a.key)
                  .map((a) => (
                    <p key={a.key}>
                      {a.displayName ? `${a.displayName} (${a.key})` : a.key} ·{" "}
                      {!a.running
                        ? "Stopped"
                        : a.healthy
                          ? "Healthy"
                          : "Unhealthy"}
                    </p>
                  ))}
                <p id={descriptionId}>
                  Removing this window can send traffic to an unhealthy
                  application. Other holds still apply.
                </p>
                <Feedback error={submit.error} />
                <button
                  disabled={!admin || submit.isPending}
                  onClick={() =>
                    submit.mutate({ action: "override", id: reviewed.id })
                  }
                >
                  Resume traffic anyway
                </button>
              </>
            ) : (
              <>
                <h2 id={titleId}>Review readiness override</h2>
                <p id={descriptionId}>This window is no longer active.</p>
              </>
            )}
            <button
              disabled={submit.isPending}
              onClick={() => override.current?.close()}
            >
              Cancel
            </button>
          </>
        )}
      </ModalDialog>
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
                type="button"
                disabled={submit.isPending}
                onClick={() => {
                  submit.reset();
                  setCancelTarget(w);
                }}
              >
                Cancel window
              </button>
            )}
            {admin && w.starts <= now && (
              <button
                disabled={submit.isPending}
                onClick={() => {
                  submit.reset();
                  setReview(w.id);
                  override.current?.showModal();
                }}
              >
                Override readiness
              </button>
            )}
          </div>
        </section>
      ))}
      <ConfirmActionDialog
        open={!!cancelTarget}
        title="Cancel maintenance window?"
        fallbackFocusRef={scheduleButton}
        impact={
          cancelTarget && (
            <>
              <p>
                <strong>
                  {cancelTarget.app || "Entire environment"} · {environment}
                </strong>
              </p>
              <p>
                {new Date(cancelTarget.starts * 1000).toLocaleString()} –{" "}
                {new Date(cancelTarget.ends * 1000).toLocaleString()}
              </p>
              <p>
                {cancelTarget.starts <= now
                  ? "Cancelling this active window immediately ends scheduled downtime for healthy applications unless another hold still applies."
                  : "Cancelling removes this scheduled downtime window before it starts."}
              </p>
            </>
          )
        }
        confirmLabel="Cancel window"
        isPending={submit.isPending}
        error={submit.error}
        onCancel={() => {
          submit.reset();
          setCancelTarget(null);
        }}
        onConfirm={() => {
          if (cancelTarget)
            submit.mutate({ action: "cancel", id: cancelTarget.id });
        }}
      />
    </>
  );
}
