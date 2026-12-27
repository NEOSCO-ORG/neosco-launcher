import { useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { ModalDialog } from "./ModalDialog";
import { Feedback, RowActionButton, TargetNodeBadge } from "./shared";

export type Policy = {
  startup?: string;
  stopSignal: string;
  stopSeconds: number;
  startSeconds?: number;
  drainSeconds?: number;
  memoryMiB: number;
  memorySeconds: number;
  memoryRestart: boolean;
  crash: boolean;
  unhealthy: boolean;
  failures: number;
  backoff: number;
  limit: number;
};
export type Recovery = { attempts: number; due: number; blocked: boolean };

export function Supervision({
  session,
  environment,
  app,
  context,
  policy,
  stopSignals,
}: {
  session: Session;
  environment: string;
  app: string;
  context?: string;
  policy: Policy;
  stopSignals: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [memory, setMemory] = useState(policy.memoryMiB > 0);
  const dialog = useRef<HTMLDialogElement>(null);
  const save = useMutation({
    mutationFn: (data: FormData) =>
      api(
        "environments/" + environment + "/apps/" + app + "/supervision",
        {
          startup: String(data.get("startup") ?? "restore"),
          stopSignal: data.get("stopSignal") ?? "",
          stopSeconds: Number(data.get("stopSeconds")),
          startSeconds: Number(data.get("startSeconds")),
          drainSeconds: Number(data.get("drainSeconds")),
          memoryMiB: Number(data.get("memoryMiB")),
          memorySeconds: Number(data.get("memorySeconds")),
          memoryRestart: data.has("memoryRestart"),
          crash: data.has("crash"),
          unhealthy: data.has("unhealthy"),
          failures: Number(data.get("failures")),
          backoff: Number(data.get("backoff")),
          limit: Number(data.get("limit")),
        },
        session.csrf,
      ),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["apps", environment] });
      dialog.current?.close();
    },
  });
  return (
    <>
      <RowActionButton
        context={context ?? app}
        onClick={() => {
          save.reset();
          setMemory(policy.memoryMiB > 0);
          setOpen(true);
          dialog.current?.showModal();
        }}
      >
        Recovery settings
      </RowActionButton>
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={save.isPending}
        onClose={() => setOpen(false)}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(new FormData(e.currentTarget));
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>Recovery for {app}</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={save.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    <X size={18} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              <p id={descriptionId}>
                Restart the active version on its current port. Maintenance,
                pending changes and unverified process identity pause recovery.
              </p>
              <label>
                Startup behavior
                <select
                  name="startup"
                  defaultValue={policy.startup || "restore"}
                >
                  <option value="restore">Restore previous state</option>
                  <option value="always">Always start</option>
                  <option value="manual">Manual</option>
                </select>
              </label>
              <small>
                Controls what happens to this process when the launcher starts.
                Surviving verified processes are always adopted without
                duplicates; pending edits, maintenance, an environment stop and
                manual mode prevent automatic startup.
              </small>
              <label>
                Startup readiness timeout (seconds)
                <input
                  type="number"
                  min={1}
                  max={120}
                  name="startSeconds"
                  required
                  defaultValue={policy.startSeconds || 8}
                />
              </label>
              <label>
                Request drain timeout (seconds)
                <input
                  type="number"
                  min={1}
                  max={120}
                  name="drainSeconds"
                  required
                  defaultValue={policy.drainSeconds || 3}
                />
              </label>
              {stopSignals ? (
                <>
                  <label>
                    Stop signal
                    <select
                      name="stopSignal"
                      defaultValue={policy.stopSignal || "TERM"}
                    >
                      <option value="TERM">SIGTERM</option>
                      <option value="INT">SIGINT</option>
                    </select>
                  </label>
                  <label>
                    Graceful stop timeout (seconds)
                    <input
                      name="stopSeconds"
                      type="number"
                      min={1}
                      max={120}
                      defaultValue={policy.stopSeconds || 3}
                      required
                    />
                  </label>
                  <small>
                    Applies to manual stops, replacements and recovery. A
                    process still running after the timeout is stopped forcibly.
                  </small>
                </>
              ) : (
                <small>Windows stops the verified process job directly.</small>
              )}
              <label className="toggle">
                <input
                  type="checkbox"
                  name="crash"
                  defaultChecked={policy.crash}
                />
                Restart after a confirmed exit
              </label>
              <label className="toggle">
                <input
                  type="checkbox"
                  name="unhealthy"
                  defaultChecked={policy.unhealthy}
                />
                Stop and restart after repeated failed checks
              </label>
              <label>
                Consecutive failed checks
                <input
                  type="number"
                  name="failures"
                  min={2}
                  max={30}
                  defaultValue={policy.failures}
                  required
                />
              </label>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={memory}
                  onChange={(e) => setMemory(e.target.checked)}
                />
                Monitor resident memory
              </label>
              {memory && (
                <>
                  <label>
                    Memory threshold (MiB)
                    <input
                      name="memoryMiB"
                      type="number"
                      min={1}
                      max={1048576}
                      required
                      defaultValue={policy.memoryMiB || 512}
                    />
                  </label>
                  <label>
                    Time above threshold (seconds)
                    <input
                      name="memorySeconds"
                      type="number"
                      min={10}
                      max={3600}
                      required
                      defaultValue={policy.memorySeconds || 60}
                    />
                  </label>
                  <label className="toggle">
                    <input
                      type="checkbox"
                      name="memoryRestart"
                      defaultChecked={policy.memoryRestart}
                    />
                    Restart on sustained high memory
                  </label>
                  <small>
                    Alert on the main process only. Child processes are
                    excluded. Restarts share the attempt limit below.
                  </small>
                </>
              )}
              <label>
                Initial delay (seconds)
                <input
                  type="number"
                  name="backoff"
                  min={5}
                  max={300}
                  defaultValue={policy.backoff}
                  required
                />
              </label>
              <label>
                Maximum attempts
                <input
                  type="number"
                  name="limit"
                  min={1}
                  max={10}
                  defaultValue={policy.limit}
                  required
                />
              </label>
              <small>
                Checks run every five seconds. The delay doubles up to five
                minutes. Five healthy minutes reset the attempt count.
              </small>
              <Feedback error={save.error} />
              <button disabled={save.isPending} className="primary">
                Save and reset attempts
              </button>
            </form>
          )
        }
      </ModalDialog>
    </>
  );
}
