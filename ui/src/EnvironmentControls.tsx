import { useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Environment, type Session } from "./api";
import { ModalDialog } from "./ModalDialog";
import { Feedback, StatusRegion, TargetNodeBadge } from "./shared";

type Result = { app: string; status: string };
type Action = "start" | "stop" | "restart" | "reload";
export function EnvironmentControls({
  session,
  env,
  paused,
  retry,
}: {
  session: Session;
  env: Environment;
  paused: boolean;
  retry: boolean;
}) {
  const [action, setAction] = useState<Action>("start");
  const dialog = useRef<HTMLDialogElement>(null);
  const change = useMutation({
    mutationFn: (downtime: boolean) =>
      api<Result[]>(
        "environments/" + env.key + "/lifecycle",
        { action, downtime },
        session.csrf,
      ),
    onSuccess: () => dialog.current?.close(),
    onSettled: async () => {
      await Promise.all([
        queries.invalidateQueries({ queryKey: ["apps", env.key] }),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  const button = (op: Action, label: string) => (
    <button
      disabled={change.isPending}
      onClick={() => {
        setAction(op);
        change.reset();
        dialog.current?.showModal();
      }}
    >
      {label}
    </button>
  );
  return (
    <section aria-label="Environment controls">
      <div className="flex gap-2 flex-wrap">
        {(paused || retry) &&
          button(
            "start",
            paused ? "Start environment" : "Retry environment start",
          )}
        {button("stop", paused ? "Retry environment stop" : "Stop environment")}
        {!paused && button("restart", "Restart environment")}
        {!paused && button("reload", "Reload pending changes")}
      </div>
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={change.isPending}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        {({ titleId, descriptionId }) => (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              change.mutate(new FormData(e.currentTarget).has("downtime"));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>
                  {action === "start"
                    ? "Start"
                    : action === "stop"
                      ? "Stop"
                      : action === "reload"
                        ? "Reload pending changes in"
                        : "Restart"}{" "}
                  {env.name}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={change.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  <X size={18} />
                </button>
              </div>
              <TargetNodeBadge />
            </div>
            <p id={descriptionId}>
              {action === "reload"
                ? "Reload changed local applications one at a time. Skip stopped applications, maintenance, release approvals and anything requiring downtime."
                : "Only applications that were running will resume. Individually stopped applications stay stopped. No release is downloaded."}
            </p>
            {action !== "start" && action !== "reload" && (
              <label className="toggle">
                <input type="checkbox" required name="downtime" />I accept the
                environment interruption
              </label>
            )}
            <Feedback error={change.error} />
            {change.isPending && (
              <p role="status">Applying environment action…</p>
            )}
            <button className="primary" disabled={change.isPending}>
              Confirm {action}
            </button>
          </form>
        )}
      </ModalDialog>
      <StatusRegion>
        {change.data && (
          <p>
            {change.data.length === 0 && action === "reload"
              ? "No pending changes on running applications."
              : `${action.charAt(0).toUpperCase() + action.slice(1)} finished for ${change.data.length} ${change.data.length === 1 ? "application" : "applications"}.`}
          </p>
        )}
      </StatusRegion>
      {change.data && (
        <ul aria-label="Application results">
          {change.data.map((r) => (
            <li key={r.app}>
              {r.app} · {r.status}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
