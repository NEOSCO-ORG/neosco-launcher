import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type Session } from "./api";
import { useLauncherContext } from "./LauncherContext";
import {
  ConfirmDialog,
  Feedback,
  OperationOutcome,
  QueryState,
  StatusRegion,
} from "./shared";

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
type DesktopBridgeResult = {
  ok: boolean;
  error?: string;
};
type DesktopBridge = {
  desktopUpdateSupported: boolean;
  serviceManager?: string | null;
  openDesktopUpdater?: () => Promise<DesktopBridgeResult>;
};
type DesktopWindow = Window & {
  __NEOSCO_DESKTOP__?: boolean;
  __NEOSCO_DESKTOP_BRIDGE__?: DesktopBridge;
};

function readDesktopCapabilities() {
  if (typeof window === "undefined") {
    return {
      inDesktop: false,
      desktopUpdateSupported: false,
      serviceManager: null as string | null,
      bridge: undefined as DesktopBridge | undefined,
    };
  }
  const win = window as DesktopWindow;
  const bridge = win.__NEOSCO_DESKTOP_BRIDGE__;
  const legacyDesktop = Boolean(win.__NEOSCO_DESKTOP__);
  if (bridge && typeof bridge === "object") {
    return {
      inDesktop: true,
      desktopUpdateSupported: Boolean(bridge.desktopUpdateSupported),
      serviceManager:
        typeof bridge.serviceManager === "string" && bridge.serviceManager
          ? bridge.serviceManager
          : null,
      bridge,
    };
  }
  return {
    inDesktop: legacyDesktop,
    desktopUpdateSupported: legacyDesktop,
    serviceManager: null as string | null,
    bridge: undefined as DesktopBridge | undefined,
  };
}

const releases = "https://github.com/NEOSCO-ORG/neosco-launcher/releases";
const statusLabels: Record<Status["state"], string> = {
  restarting: "Restarting",
  succeeded: "Succeeded",
  "rolled-back": "Rolled back",
  failed: "Failed",
};
export function Updates({ session }: { session: Session }) {
  const launcher = useLauncherContext();
  const [selected, setSelected] = useState<{
    version: string;
    sha256: string;
    notes?: string;
  } | null>(null);
  const [desktopHandoffPending, setDesktopHandoffPending] = useState(false);
  const [desktopHandoffError, setDesktopHandoffError] = useState<Error | null>(
    null,
  );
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
      setSelected(null);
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
  const desktop = readDesktopCapabilities();
  const canOneClickDesktopUpdate = Boolean(
    data?.desktopManaged &&
    desktop.inDesktop &&
    !launcher.isRemote &&
    desktop.desktopUpdateSupported,
  );
  const effectiveServiceManager =
    data?.serviceManager ||
    (!launcher.isRemote ? desktop.serviceManager : "") ||
    "";
  const portable = !data?.desktopManaged && !data?.packageManaged;
  async function handleDesktopUpdateHandoff() {
    if (desktopHandoffPending) return;
    setDesktopHandoffError(null);
    if (!desktop.desktopUpdateSupported) {
      setDesktopHandoffError(
        new Error(
          "One-click desktop updates are only available on Windows and macOS.",
        ),
      );
      return;
    }
    if (typeof desktop.bridge?.openDesktopUpdater === "function") {
      setDesktopHandoffPending(true);
      try {
        const result = await desktop.bridge.openDesktopUpdater();
        if (!result?.ok) {
          setDesktopHandoffError(
            new Error(
              result?.error ||
                "Could not open the desktop updater. Open Desktop Status and Service from the app menu to check for updates.",
            ),
          );
        }
      } catch (err) {
        setDesktopHandoffError(
          err instanceof Error ? err : new Error(String(err)),
        );
      } finally {
        setDesktopHandoffPending(false);
      }
      return;
    }
    location.assign("/neosco-launcher/desktop/update");
  }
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
      setSelected(null);
    }
  }, [selected, apply.isPending, error, data, portable, candidate]);
  const versionLabel = launcher.isRemote
    ? data?.current
      ? `Version ${data.current}`
      : updates.isPending
        ? "Loading version…"
        : "Version unavailable"
    : `Version ${data?.current ?? session.version}`;
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="launcher-updates" tabIndex={-1}>
          Launcher updates
        </h2>
        <strong>{versionLabel}</strong>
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
        dataUpdatedAt={updates.dataUpdatedAt}
        refetch={updates.refetch}
        loadingLabel="Loading launcher updates…"
      >
        {(data) => (
          <>
            {!data.keyConfigured && (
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
            {data.desktopManaged &&
              (canOneClickDesktopUpdate ? (
                <p className="hint">
                  This engine is part of the desktop app. Use Update desktop app
                  when a release is available to verify and install the complete
                  desktop package
                  {effectiveServiceManager
                    ? "; the desktop updater coordinates restarting the host service and exits the desktop app during installation."
                    : "; the desktop app exits and relaunches during installation."}
                </p>
              ) : (
                <p className="hint">
                  {launcher.isRemote
                    ? `The engine on ${launcher.label} is part of that host's desktop app. Install the complete desktop package on ${launcher.label} to update both together.`
                    : desktop.inDesktop && !desktop.desktopUpdateSupported
                      ? "This engine is part of the desktop app. One-click desktop updates are only available on Windows and macOS; install the complete desktop package manually from GitHub Releases."
                      : "This engine is part of the desktop app. Install the complete desktop package to update both together."}
                  {effectiveServiceManager &&
                    (launcher.isRemote
                      ? ` Stop the host service on ${launcher.label} before replacing the app and start it again before reopening.`
                      : " Stop the host service before replacing the app and start it again before reopening.")}
                </p>
              ))}
            {data.packageManaged && (
              <p className="hint">
                Update through the package manager that installed this launcher.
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
              <input type="hidden" name="url" value={data.url} />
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
                    !data.keyConfigured ||
                    check.isPending ||
                    save.isPending ||
                    apply.isPending
                  }
                  onClick={() => check.mutate(data.check)}
                >
                  {check.isPending ? "Checking…" : "Check for updates"}
                </button>
              </div>
              <StatusRegion as="small">
                {save.isSuccess ? "Update settings saved" : null}
              </StatusRegion>
            </form>
            <Feedback
              error={
                data.keyConfigured && !check.isPending
                  ? (failure ?? null)
                  : null
              }
            />
            {data.keyConfigured &&
              !check.isPending &&
              !failure &&
              data.check && (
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
                            new Date(
                              data.check.nextCheck * 1000,
                            ).toLocaleString()
                          : ""}
                      </span>
                      {data.check.version && (
                        <code>
                          {data.check.version}
                          {data.check.commit ? " · " + data.check.commit : ""}
                        </code>
                      )}
                      {portable && data.check.sha256 && (
                        <code>SHA-256 {data.check.sha256}</code>
                      )}
                      {data.check.notes && <p>{data.check.notes}</p>}
                    </>
                  )}
                  {candidate && canOneClickDesktopUpdate && (
                    <button
                      type="button"
                      className="primary"
                      disabled={desktopHandoffPending}
                      onClick={() => void handleDesktopUpdateHandoff()}
                    >
                      {desktopHandoffPending
                        ? "Opening desktop updater…"
                        : "Update desktop app"}
                    </button>
                  )}
                  <Feedback error={desktopHandoffError} />
                  {candidate && data.desktopManaged && github && (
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
                      }}
                    >
                      Apply update
                    </button>
                  )}
                </div>
              )}
            {data.status && (
              <OperationOutcome
                failed={
                  data.status.state === "failed" ||
                  data.status.state === "rolled-back"
                }
                title={`Update status · ${statusLabels[data.status.state]}`}
                summary={
                  <>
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
                  </>
                }
                footer={new Date(data.status.updatedAt * 1000).toLocaleString()}
              />
            )}
            <ConfirmDialog
              open={Boolean(selected)}
              ariaLabel="Apply launcher update"
              title={selected ? `Apply ${selected.version}` : "Apply update"}
              impact={
                selected ? (
                  <>
                    <p>
                      The signed metadata and artifact will be verified, the
                      staged launcher will run a self-check, and the running
                      engine will restart. If the new launcher is not ready
                      within the watchdog window, the previous binary is
                      restored automatically. Running applications are left
                      running for adoption.
                    </p>
                    <code>SHA-256 {selected.sha256}</code>
                    {selected.notes && <p>{selected.notes}</p>}
                  </>
                ) : undefined
              }
              checkboxLabel={
                selected
                  ? "I understand that the launcher will restart to install this update"
                  : undefined
              }
              isPending={apply.isPending}
              error={apply.error}
              confirmLabel="Confirm update"
              pendingLabel="Preparing…"
              confirmAriaLabel="Confirm update"
              danger
              formKey={
                selected ? `${selected.version}:${selected.sha256}` : undefined
              }
              onClose={() => {
                if (!apply.isPending) setSelected(null);
              }}
              onConfirm={() => {
                if (!selected) return;
                apply.mutate({
                  version: selected.version,
                  sha256: selected.sha256,
                  confirm: true,
                });
              }}
            />
          </>
        )}
      </QueryState>
    </section>
  );
}
