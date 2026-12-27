import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, queries, type Environment, type Session } from "./api";
import { ConfirmDialog, StatusRegion } from "./shared";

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
  const [open, setOpen] = useState(false);
  const change = useMutation({
    mutationFn: (downtime: boolean) =>
      api<Result[]>(
        "environments/" + env.key + "/lifecycle",
        { action, downtime },
        session.csrf,
      ),
    onSuccess: () => setOpen(false),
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
        setOpen(true);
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
      <ConfirmDialog
        open={open}
        ariaLabel="Environment action"
        title={`${
          action === "start"
            ? "Start"
            : action === "stop"
              ? "Stop"
              : action === "reload"
                ? "Reload pending changes in"
                : "Restart"
        } ${env.name}`}
        confirmLabel={`Confirm ${action}`}
        danger={action === "stop" || action === "restart"}
        isPending={change.isPending}
        error={change.error}
        formKey={action}
        onClose={() => setOpen(false)}
        onSubmit={(form) => {
          change.mutate(new FormData(form).has("downtime"));
        }}
      >
        <p>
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
        {change.isPending && <p role="status">Applying environment action…</p>}
      </ConfirmDialog>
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
