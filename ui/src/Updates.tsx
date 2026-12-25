import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { api, type Session } from "./api";
import { Feedback, QueryState } from "./shared";

type Check = {
  current: string;
  version?: string;
  commit?: string;
  publishedAt?: string;
  notes?: string;
  sha256?: string;
  size?: number;
  available: boolean;
  checkedAt: number;
  nextCheck?: number;
  error?: string;
};
type Status = {
  state: "restarting" | "succeeded" | "rolled-back" | "failed";
  currentVersion: string;
  targetVersion?: string;
  targetSHA256?: string;
  previousVersion?: string;
  message?: string;
  updatedAt: number;
};
type View = {
  current: string;
  url: string;
  intervalHours: number;
  keyConfigured: boolean;
  desktopManaged: boolean;
  packageManaged: boolean;
  serviceManager: string;
  check?: Check;
  status?: Status;
};
const releases = "https://github.com/NEOSCO-ORG/neosco-launcher/releases";
const statusLabels: Record<Status["state"], string> = {
  restarting: "Restarting",
  succeeded: "Succeeded",
  "rolled-back": "Rolled back",
  failed: "Failed",
};
export function Updates({ session }: { session: Session }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [selected, setSelected] = useState<{
    version: string;
    sha256: string;
    notes?: string;
  } | null>(null);
  const key = ["updates", session.username];
  const updates = useQuery({
    queryKey: key,
    queryFn: () => api<View>("updates"),
    refetchInterval: 10000,
  });
  const { data, error, refetch } = updates;
  const save = useMutation({
    mutationFn: (form: FormData) =>
      api(
        "updates/configure",
        {
          url: String(form.get("url") ?? "").trim(),
          intervalHours: Number(form.get("intervalHours")),
        },
        session.csrf,
      ),
    onSuccess: () => {
      check.reset();
      apply.reset();
      return refetch();
    },
  });
  const check = useMutation({
    mutationFn: (_previous: Check | undefined) =>
      api<Check>("updates/check", {}, session.csrf),
    onSettled: () => refetch(),
  });
  const apply = useMutation({
    mutationFn: (body: { version: string; sha256: string; confirm: boolean }) =>
      api("updates/apply", body, session.csrf),
    onSuccess: async () => {
      dialog.current?.close();
      await refetch();
    },
  });
  // A manual failure can precede a stored check (e.g. missing signing key).
  // A later successful scheduled check supersedes that failure.
  const failure =
    check.isError && check.variables === data?.check ? check.error : null;
  const available =
    !check.isPending &&
    !save.isPending &&
    !failure &&
    !error &&
    data?.keyConfigured &&
    data.check &&
    !data.check.error &&
    data.check.available;
  const github = data?.url === releases + "/latest/download/update.json";
  const portable = !data?.desktopManaged && !data?.packageManaged;
  const candidate =
    available && data?.check?.version && data.check.sha256
      ? {
          version: data.check.version,
          sha256: data.check.sha256,
          notes: data.check.notes,
        }
      : null;
  useEffect(() => {
    if (!selected || apply.isPending || error || !data) return;
    if (
      !portable ||
      !candidate ||
      candidate.version !== selected.version ||
      candidate.sha256 !== selected.sha256
    ) {
      dialog.current?.close();
      setSelected(null);
    }
  }, [selected, apply.isPending, error, data, portable, candidate]);
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="launcher-updates" tabIndex={-1}>
          Launcher updates
        </h2>
        <strong>Version {data?.current ?? session.version}</strong>
      </div>
      <p>
        Check for signed releases{" "}
        {github && (
          <>
            on{" "}
            <a href={releases} target="_blank" rel="noreferrer">
              GitHub Releases
            </a>{" "}
          </>
        )}
        manually or on a schedule. Checks never install updates.
      </p>
      <Feedback error={save.error} />
      <QueryState
        isPending={updates.isPending}
        isFetching={updates.isFetching}
        error={updates.error}
        data={updates.data}
        refetch={updates.refetch}
        loadingLabel="Loading launcher updates…"
      >
        {(view) => (
          <>
            {!view.keyConfigured && (
              <div className="release">
                <a target="_blank" rel="noreferrer" href={releases + "/latest"}>
                  Get the complete desktop package
                </a>
                <p>
                  Update signing key is not configured. Signed checks require a
                  build with a pinned public key or a trusted
                  NEOSCO_UPDATE_PUBLIC_KEY. Restart the launcher after setting
                  it.
                </p>
              </div>
            )}
            {view.desktopManaged && (
              <p className="hint">
                This engine is part of the desktop app. Install the complete
                desktop package to update both together.
                {view.serviceManager &&
                  " Stop the host service before replacing the app and start it again before reopening."}
              </p>
            )}
            {view.packageManaged && (
              <p className="hint">
                Update through the package manager that installed this launcher.
              </p>
            )}
            {view.serviceManager &&
              !view.packageManaged &&
              !view.desktopManaged && (
                <p className="hint">
                  Service ownership: {view.serviceManager}. Confirmed updates
                  restart through the service manager.
                </p>
              )}
            <form
              key={[view.url, view.intervalHours].join("-")}
              onChange={() => save.reset()}
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(new FormData(e.currentTarget));
              }}
            >
              <input type="hidden" name="url" value={view.url} />
              <label>
                Check interval hours
                <input
                  type="number"
                  name="intervalHours"
                  min={0}
                  max={720}
                  required
                  defaultValue={view.intervalHours}
                />
              </label>
              <p className="hint">
                Set the interval to zero to disable scheduled checks. Scheduled
                checks never install an update.
              </p>
              <div className="actions">
                <button
                  disabled={
                    save.isPending || check.isPending || apply.isPending
                  }
                >
                  Save update settings
                </button>
                <button
                  type="button"
                  disabled={
                    !view.keyConfigured ||
                    check.isPending ||
                    save.isPending ||
                    apply.isPending
                  }
                  onClick={() => check.mutate(view.check)}
                >
                  {check.isPending ? "Checking…" : "Check for updates"}
                </button>
              </div>
              {save.isSuccess && (
                <small role="status">Update settings saved</small>
              )}
            </form>
            {!view.keyConfigured ? null : !check.isPending && failure ? (
              <Feedback error={failure} />
            ) : (
              !check.isPending &&
              view.check && (
                <div className="release">
                  {view.check.error ? (
                    <span role="alert">Check failed: {view.check.error}</span>
                  ) : (
                    <>
                      <strong>
                        {view.check.available
                          ? `Version ${view.check.version} available`
                          : "Launcher is up to date"}
                      </strong>
                      <span>
                        Checked{" "}
                        {new Date(view.check.checkedAt * 1000).toLocaleString()}
                        {view.check.nextCheck
                          ? " · Next " +
                            new Date(
                              view.check.nextCheck * 1000,
                            ).toLocaleString()
                          : ""}
                      </span>
                      {view.check.version && (
                        <code>
                          {view.check.version}
                          {view.check.commit ? " · " + view.check.commit : ""}
                        </code>
                      )}
                      {portable && view.check.sha256 && (
                        <code>SHA-256 {view.check.sha256}</code>
                      )}
                      {view.check.notes && <p>{view.check.notes}</p>}
                    </>
                  )}
                  {candidate && view.desktopManaged && github && (
                    <a
                      href={
                        releases +
                        "/tag/v" +
                        encodeURIComponent(candidate.version)
                      }
                      target="_blank"
                      rel="noreferrer"
                    >
                      Get desktop installer for {candidate.version} ↗
                    </a>
                  )}
                  {portable && candidate && (
                    <button
                      className="primary"
                      disabled={apply.isPending}
                      onClick={() => {
                        apply.reset();
                        setSelected(candidate);
                        dialog.current?.showModal();
                      }}
                    >
                      Apply update
                    </button>
                  )}
                </div>
              )
            )}
            {view.status && (
              <div className="release">
                <strong>
                  Update status · {statusLabels[view.status.state]}
                </strong>
                {view.status.message && <span>{view.status.message}</span>}
                <span>
                  Current {view.status.currentVersion}
                  {view.status.targetVersion
                    ? " · Target " + view.status.targetVersion
                    : ""}
                  {view.status.previousVersion
                    ? " · Previous " + view.status.previousVersion
                    : ""}
                </span>
                <small>
                  {new Date(view.status.updatedAt * 1000).toLocaleString()}
                </small>
              </div>
            )}
            <dialog
              ref={dialog}
              aria-label="Apply launcher update"
              onCancel={(e) => {
                if (apply.isPending) e.preventDefault();
              }}
              onClose={() => {
                dialog.current?.querySelector("form")?.reset();
                if (!apply.isPending) setSelected(null);
              }}
            >
              {selected && (
                <form
                  key={`${selected.version}:${selected.sha256}`}
                  onSubmit={(e) => {
                    e.preventDefault();
                    apply.mutate({
                      version: selected.version,
                      sha256: selected.sha256,
                      confirm: new FormData(e.currentTarget).has("confirm"),
                    });
                  }}
                >
                  <div className="titlebar">
                    <h2>Apply {selected.version}</h2>
                    <button
                      type="button"
                      aria-label="Close"
                      disabled={apply.isPending}
                      onClick={() => dialog.current?.close()}
                    >
                      ×
                    </button>
                  </div>
                  <p>
                    The signed metadata and artifact will be verified, the
                    staged launcher will run a self-check, and the running
                    engine will restart. If the new launcher is not ready within
                    the watchdog window, the previous binary is restored
                    automatically. Running applications are left running for
                    adoption.
                  </p>
                  <code>SHA-256 {selected.sha256}</code>
                  {selected.notes && <p>{selected.notes}</p>}
                  <label className="toggle">
                    <input type="checkbox" name="confirm" required />I
                    understand that the launcher will restart to install this
                    update
                  </label>
                  <Feedback error={apply.error} />
                  <button
                    className="primary"
                    disabled={apply.isPending}
                    aria-label="Confirm update"
                  >
                    {apply.isPending ? "Preparing…" : "Confirm update"}
                  </button>
                </form>
              )}
            </dialog>
          </>
        )}
      </QueryState>
    </section>
  );
}
