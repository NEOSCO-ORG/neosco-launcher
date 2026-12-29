import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, queries, type Environment, type Session } from "./api";
import { ConfirmDialog, StatusRegion } from "./shared";

type Result = { app: string; status: string };
type Action = "start" | "stop" | "restart" | "reload";

function actionTitle(action: Action, envName: string): string {
  switch (action) {
    case "start":
      return `Start ${envName}`;
    case "stop":
      return `Stop ${envName}`;
    case "restart":
      return `Restart ${envName}`;
    case "reload":
      return `Reload pending changes in ${envName}`;
  }
}

function actionImpact(action: Action, envName: string): string {
  switch (action) {
    case "start":
      return "Only applications that were running will resume. Individually stopped applications stay stopped. No release is downloaded.";
    case "stop":
      return `Running applications in ${envName} will stop and public traffic, deployments and automatic recovery will pause until the environment starts again.`;
    case "restart":
      return `Running applications in ${envName} will restart and public traffic will pause briefly while processes cycle. Individually stopped applications stay stopped.`;
    case "reload":
      return "Reload changed local applications one at a time. Skip stopped applications, maintenance, release approvals and anything requiring downtime.";
  }
}

export function EnvironmentControls({
  session,
  env,
  paused,
  retry,
  reloadCount,
  runningApps = [],
}: {
  session: Session;
  env: Environment;
  paused: boolean;
  retry: boolean;
  reloadCount: number;
  runningApps?: string[];
}) {
  const [pendingAction, setPendingAction] = useState<Action | null>(null);
  const [completedAction, setCompletedAction] = useState<Action>("start");
  const change = useMutation({
    mutationFn: ({ action, downtime }: { action: Action; downtime: boolean }) =>
      api<Result[]>(
        "environments/" + env.key + "/lifecycle",
        { action, downtime },
        session.csrf,
      ),
    onSuccess: (_data, variables) => {
      setCompletedAction(variables.action);
      setPendingAction(null);
    },
    onSettled: async () => {
      await Promise.all([
        queries.invalidateQueries({ queryKey: ["apps", env.key] }),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  const button = (op: Action, label: string) => (
    <button
      disabled={
        change.isPending ||
        (op === "reload" ? !reloadCount : op !== "start" && !runningApps.length)
      }
      onClick={() => {
        change.reset();
        setPendingAction(op);
      }}
    >
      {label}
      {op !== "start" &&
        " · " + (op === "reload" ? reloadCount : runningApps.length)}
    </button>
  );
  const activeAction = pendingAction ?? completedAction;
  const disruptive = pendingAction === "stop" || pendingAction === "restart";
  return (
    <section aria-label="Environment controls">
      <div className="flex gap-2 flex-wrap">
        {(paused || retry) &&
          button(
            "start",
            paused ? "Start environment" : "Retry environment start",
          )}
        {(!paused || runningApps.length > 0) &&
          button(
            "stop",
            paused ? "Retry environment stop" : "Stop environment",
          )}
        {!paused && button("restart", "Restart environment")}
        {!paused && button("reload", "Reload pending changes")}
      </div>
      {paused && runningApps.length > 0 && (
        <p role="alert">Still running · {runningApps.join(", ")}</p>
      )}
      <ConfirmDialog
        open={pendingAction !== null}
        title={actionTitle(activeAction, env.name)}
        targetContext={
          <p className="hint">
            Environment: <strong>{env.name}</strong> ({env.key}) ·{" "}
            {runningApps.length === 0
              ? "No running applications"
              : `${runningApps.length} running ${runningApps.length === 1 ? "application" : "applications"}: ${runningApps.join(", ")}`}
          </p>
        }
        impact={
          <>
            <p>{actionImpact(activeAction, env.name)}</p>
            {change.isPending && (
              <p role="status">Applying environment action…</p>
            )}
          </>
        }
        confirmLabel={`Confirm ${activeAction}`}
        danger={disruptive}
        checkboxLabel={
          disruptive ? "I accept the environment interruption" : undefined
        }
        isPending={change.isPending}
        error={change.error}
        onClose={() => {
          change.reset();
          setPendingAction(null);
        }}
        onConfirm={() => {
          if (!pendingAction) return;
          change.mutate({
            action: pendingAction,
            downtime: disruptive,
          });
        }}
      />
      <StatusRegion>
        {change.data && (
          <p>
            {change.data.length === 0 && completedAction === "reload"
              ? "No pending changes on running applications."
              : `${completedAction.charAt(0).toUpperCase() + completedAction.slice(1)} finished for ${change.data.length} ${change.data.length === 1 ? "application" : "applications"}.`}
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
