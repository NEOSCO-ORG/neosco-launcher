import { useMutation, useQuery } from "@tanstack/react-query";
import { useRef } from "react";
import { api, queries, type Session } from "./api";
import { Feedback, QueryState } from "./shared";

type Info = {
  mode: "user" | "service";
  manager: string;
  serviceName: string;
  executable: string;
  dataDir: string;
  desktopManaged: boolean;
  startup: { restore: number; always: number; manual: number };
  installCommand: string;
  applicationCount: number;
};
type Summary = {
  stopped: number;
  failed: number;
  results: { environment: string; app: string; status: string }[];
};

export function HostService({ session }: { session: Session }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const service = useQuery({
    queryKey: ["host-service", session.username],
    queryFn: () => api<Info>("service"),
  });
  const stop = useMutation({
    mutationFn: () => api<Summary>("stop-all", { confirm: true }, session.csrf),
    onSuccess: async () => {
      dialog.current?.close();
      await Promise.all([
        service.refetch(),
        queries.invalidateQueries({ queryKey: ["apps"] }),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="service" tabIndex={-1}>
          Host service
        </h2>
        <strong>
          {service.data
            ? service.data.mode === "service"
              ? "Service mode · " + service.data.manager
              : "User mode"
            : ""}
        </strong>
      </div>
      <Feedback error={stop.error} />
      <QueryState
        isPending={service.isPending}
        isFetching={service.isFetching}
        error={service.error}
        data={service.data}
        refetch={service.refetch}
        loadingLabel="Loading host service…"
      >
        {(data) => (
          <>
            <p>
              {data.mode === "service"
                ? `Running under ${data.manager} as the single ${data.serviceName} service. It starts with the host and re-adopts managed applications across service restarts and launcher upgrades. A normal service stop leaves applications running unless Stop all applications is used.`
                : `Running in user mode under your account. Application management capabilities are the same as service mode, but the engine does not start automatically at boot. Install the native host service from an administrator terminal:`}
            </p>
            {data.mode === "user" && <code>{data.installCommand}</code>}
            {data.desktopManaged && (
              <p className="hint">
                {data.mode === "service"
                  ? "Closing the desktop app or stopping applications leaves the host service and its ports running."
                  : "You can install the host service from the desktop status window."}
              </p>
            )}
            <div className="release">
              <strong>Service identity</strong>
              <span>
                {data.serviceName} · {data.manager || "user mode"}
              </span>
              <code>{data.executable}</code>
              <small>Data directory: {data.dataDir}</small>
            </div>
            <div className="release">
              <strong>Process startup policies</strong>
              <span>
                {data.startup.restore} restore previous state ·{" "}
                {data.startup.always} always start · {data.startup.manual}{" "}
                manual
              </span>
              <small>
                Configure startup behavior in an application&apos;s Recovery
                settings. Surviving verified processes are always adopted
                without duplicates.
              </small>
            </div>
            <div className="actions">
              <button
                type="button"
                disabled={stop.isPending || data.applicationCount === 0}
                onClick={() => {
                  stop.reset();
                  dialog.current?.showModal();
                }}
              >
                Stop all applications
              </button>
              {stop.data && (
                <small role="status">
                  Stopped {stop.data.stopped} application
                  {stop.data.stopped === 1 ? "" : "s"}
                  {stop.data.failed ? ` · ${stop.data.failed} failed` : ""}
                </small>
              )}
            </div>
            <dialog
              ref={dialog}
              aria-label="Stop all applications"
              onCancel={(e) => {
                if (stop.isPending) e.preventDefault();
              }}
              onClose={() => dialog.current?.querySelector("form")?.reset()}
            >
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!new FormData(e.currentTarget).has("confirm")) return;
                  stop.mutate();
                }}
              >
                <div className="titlebar">
                  <h2>Stop all applications</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={stop.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    ×
                  </button>
                </div>
                <p>
                  This explicitly stops every running managed process and static
                  application across all environments. Launcher operation and
                  the host service remain active. Applications configured to
                  always start will start again only on the next launcher start.
                </p>
                <label className="toggle">
                  <input type="checkbox" name="confirm" required />I understand
                  that all managed applications will be stopped
                </label>
                <Feedback error={stop.error} />
                <button
                  className="primary"
                  disabled={stop.isPending}
                  aria-label="Confirm stop all"
                >
                  {stop.isPending ? "Stopping…" : "Stop all applications"}
                </button>
              </form>
            </dialog>
          </>
        )}
      </QueryState>
    </section>
  );
}
