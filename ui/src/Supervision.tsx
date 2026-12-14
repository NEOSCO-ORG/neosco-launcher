import { useRef } from "react";
import { useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

export type Policy = {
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
  policy,
}: {
  session: Session;
  environment: string;
  app: string;
  policy: Policy;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const save = useMutation({
    mutationFn: (data: FormData) =>
      api(
        "environments/" + environment + "/apps/" + app + "/supervision",
        {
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
      <button
        onClick={() => {
          save.reset();
          dialog.current?.querySelector("form")?.reset();
          dialog.current?.showModal();
        }}
      >
        Recovery settings
      </button>
      <dialog ref={dialog} aria-label="Process recovery">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>Recovery for {app}</h2>
            <button
              type="button"
              aria-label="Close"
              onClick={() => dialog.current?.close()}
            >
              <X size={18} />
            </button>
          </div>
          <p>
            Restart the active version on its current port. Maintenance, pending
            changes and unverified process identity pause recovery.
          </p>
          <label className="toggle">
            <input type="checkbox" name="crash" defaultChecked={policy.crash} />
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
            Checks run every five seconds. The delay doubles up to five minutes.
            Five healthy minutes reset the attempt count.
          </small>
          <Feedback error={save.error} />
          <button disabled={save.isPending} className="primary">
            Save and reset attempts
          </button>
        </form>
      </dialog>
    </>
  );
}
