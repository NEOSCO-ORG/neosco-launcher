import { useMutation, useQuery } from "@tanstack/react-query";
import { useRef } from "react";
import { api, type Session } from "./api";
import { Feedback } from "./shared";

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
const statusLabels: Record<Status["state"], string> = {
  restarting: "Restarting",
  succeeded: "Succeeded",
  "rolled-back": "Rolled back",
  failed: "Failed",
};
export function Updates({ session }: { session: Session }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const key = ["updates", session.username];
  const { data, error, refetch } = useQuery({
    queryKey: key,
    queryFn: () => api<View>("updates"),
    refetchInterval: 10000,
  });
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
    mutationFn: () => api<Check>("updates/check", {}, session.csrf),
    onSuccess: () => refetch(),
  });
  const apply = useMutation({
    mutationFn: (body: { version: string; sha256: string; confirm: boolean }) =>
      api("updates/apply", body, session.csrf),
    onSuccess: async () => {
      dialog.current?.close();
      await refetch();
    },
  });
  const available = data?.check && !data.check.error && data.check.available;
  const candidate =
    available && data?.check?.version && data.check.sha256
      ? {
          version: data.check.version,
          sha256: data.check.sha256,
          notes: data.check.notes,
        }
      : null;
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Launcher updates</h2>
        <strong>Version {data?.current ?? session.version}</strong>
      </div>
      <p>
        Check a signed update metadata URL manually or on a schedule. Nothing is
        downloaded or installed until you review the version, digest and release
        notes and confirm an update.
      </p>
      <Feedback error={error ?? save.error ?? check.error ?? apply.error} />
      {data && (
        <>
          {!data.keyConfigured && (
            <p role="alert">
              Update signing key is not configured. Set NEOSCO_UPDATE_PUBLIC_KEY
              or build with a pinned public key before checking or installing
              updates.
            </p>
          )}
          {data.desktopManaged && (
            <p role="alert">
              This engine is managed by the desktop package. Update through the
              desktop application.
            </p>
          )}
          {data.packageManaged && (
            <p role="alert">
              This engine is managed by a system package. Update through the
              package manager.
            </p>
          )}
          {data.serviceManager &&
            !data.packageManaged &&
            !data.desktopManaged && (
              <p className="hint">
                Service ownership: {data.serviceManager}. Confirmed updates
                restart through the service manager.
              </p>
            )}
          <form
            key={[data.url, data.intervalHours].join("-")}
            onChange={() => save.reset()}
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(new FormData(e.currentTarget));
            }}
          >
            <label>
              Update metadata URL
              <input
                type="url"
                name="url"
                maxLength={2048}
                placeholder="https://releases.example.test/latest.json"
                defaultValue={data.url}
              />
            </label>
            <label>
              Check interval hours
              <input
                type="number"
                name="intervalHours"
                min={0}
                max={720}
                required
                defaultValue={data.intervalHours}
              />
            </label>
            <p className="hint">
              Leave the URL empty or set the interval to zero to disable
              scheduled checks. Scheduled checks never install an update.
            </p>
            <div className="actions">
              <button disabled={save.isPending}>Save update settings</button>
              <button
                type="button"
                disabled={check.isPending || data.url === ""}
                onClick={() => check.mutate()}
              >
                {check.isPending ? "Checking…" : "Check for updates"}
              </button>
            </div>
            {save.isSuccess && (
              <small role="status">Update settings saved</small>
            )}
          </form>
          {data.check && (
            <div className="release">
              {data.check.error ? (
                <span role="alert">Check failed: {data.check.error}</span>
              ) : (
                <>
                  <strong>
                    {data.check.available
                      ? `Version ${data.check.version} available`
                      : "Launcher is up to date"}
                  </strong>
                  <span>
                    Checked{" "}
                    {new Date(data.check.checkedAt * 1000).toLocaleString()}
                    {data.check.nextCheck
                      ? " · Next " +
                        new Date(data.check.nextCheck * 1000).toLocaleString()
                      : ""}
                  </span>
                  {data.check.version && (
                    <code>
                      {data.check.version}
                      {data.check.commit ? " · " + data.check.commit : ""}
                    </code>
                  )}
                  {data.check.sha256 && (
                    <code>SHA-256 {data.check.sha256}</code>
                  )}
                  {data.check.notes && <p>{data.check.notes}</p>}
                </>
              )}
              {candidate && (
                <button
                  className="primary"
                  disabled={
                    apply.isPending ||
                    data.desktopManaged ||
                    data.packageManaged ||
                    !data.keyConfigured
                  }
                  onClick={() => {
                    apply.reset();
                    dialog.current?.showModal();
                  }}
                >
                  Apply update
                </button>
              )}
            </div>
          )}
          {data.status && (
            <div className="release">
              <strong>Update status · {statusLabels[data.status.state]}</strong>
              {data.status.message && <span>{data.status.message}</span>}
              <span>
                Current {data.status.currentVersion}
                {data.status.targetVersion
                  ? " · Target " + data.status.targetVersion
                  : ""}
                {data.status.previousVersion
                  ? " · Previous " + data.status.previousVersion
                  : ""}
              </span>
              <small>
                {new Date(data.status.updatedAt * 1000).toLocaleString()}
              </small>
            </div>
          )}
          <dialog
            key={JSON.stringify([
              data.url,
              data.current,
              candidate?.version,
              candidate?.sha256,
              data.packageManaged,
              data.desktopManaged,
              data.keyConfigured,
            ])}
            ref={dialog}
            aria-label="Apply launcher update"
            onClose={() => dialog.current?.querySelector("form")?.reset()}
          >
            {candidate && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  apply.mutate({
                    version: candidate.version,
                    sha256: candidate.sha256,
                    confirm: new FormData(e.currentTarget).has("confirm"),
                  });
                }}
              >
                <div className="titlebar">
                  <h2>Apply {candidate.version}</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    onClick={() => dialog.current?.close()}
                  >
                    ×
                  </button>
                </div>
                <p>
                  The signed metadata and artifact will be verified, the staged
                  launcher will run a self-check, and the running engine will
                  restart. If the new launcher is not ready within the watchdog
                  window, the previous binary is restored automatically. Running
                  applications are left running for adoption.
                </p>
                <code>SHA-256 {candidate.sha256}</code>
                {candidate.notes && <p>{candidate.notes}</p>}
                <label className="toggle">
                  <input type="checkbox" name="confirm" required />I understand
                  that the launcher will restart to install this update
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
    </section>
  );
}
