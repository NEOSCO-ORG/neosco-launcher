import { navigateRoute } from "./navigation";
import { KeyField, PublicAPI, BaseURL } from "./FormFields";
import { appAddress } from "./appAddress";
import { deploymentAction } from "./deploymentAction";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Environment, type Session } from "./api";
import { ModalDialog } from "./ModalDialog";
import {
  Feedback,
  QueryState,
  RowActionButton,
  TargetNodeBadge,
} from "./shared";

export type Approval = {
  required?: string[];
  source: string;
  repository: string;
  channel: string;
  component: string;
  variant: string;
  version: string;
  sha256: string;
  commit: string;
};
export type HistoryEntry = {
  id: number;
  actor: string;
  installed: string;
  release?: Approval;
};
export type Compatibility = {
  api?: string;
  standalone?: boolean;
  parallel?: boolean;
  minimumSchema?: number;
  maximumSchema?: number;
};
type Defaults = {
  path?: string;
  args?: string[];
  workingDir?: string;
  port?: string;
  probe?: string;
  health?: string;
  compatibility?: Compatibility;
  requiredVariables?: string[];
};
type Target = {
  activeRelease?: Approval;
  displayName?: string;
  tlsDomain?: string;
  prefix: string;
  route: { alias: string; domain: string };
  healthy: boolean;
  maintenance: boolean;
  scheduled: boolean;
  history?: HistoryEntry[];
  key: string;
  kind: string;
  running: boolean;
  parallel: boolean;
  activeApiVersion?: string;
  probe?: string;
  stopping?: boolean;
  desired?: {
    api?: string;
    apiApp?: string;
    apiVersion?: string;
    release?: Approval;
    args?: string[];
    path: string;
    workingDir?: string;
    parallel?: boolean;
    probe?: string;
    health?: string;
  };
};
function APIEndpoint({
  version,
  targets,
  site,
}: {
  version: string;
  targets: Target[];
  site?: Target;
}) {
  const current = site?.desired;
  const keep = current?.apiVersion === version && current.release;
  const [choice, choose] = useState(keep ? "#keep" : "");
  const external = choice === "#external";
  return (
    <fieldset>
      <legend>API {version}</legend>
      <label>
        API endpoint
        <select
          required
          value={choice}
          onChange={(e) => choose(e.target.value)}
        >
          <option value="">Choose an endpoint</option>
          {keep && (
            <option value="#keep">
              Keep {current.apiApp}
              {current.api}
            </option>
          )}
          {targets
            .filter(
              (t) =>
                t.kind === "process" &&
                t.probe === "http" &&
                !t.stopping &&
                t.activeApiVersion === version,
            )
            .map((t) => (
              <option key={t.key} value={t.key}>
                {t.key} · {version}
              </option>
            ))}
          <option value="#external">External HTTPS endpoint</option>
        </select>
      </label>
      {external ? (
        <>
          <label>
            External API URL
            <BaseURL name="api" placeholder="https://example.test/api" />
          </label>
          <label className="toggle">
            <input
              type="checkbox"
              name="externalApiVersion"
              value={version}
              required
            />
            I verified this endpoint supports {version}
          </label>
        </>
      ) : choice && choice !== "#keep" ? (
        <>
          <input type="hidden" name="apiApp" value={choice} />
          <label>
            API path within the process (optional)
            <input
              key={choice}
              name="api"
              pattern="/(?!/).*"
              title="Start with a single slash, for example /api."
              placeholder="/api"
              defaultValue={choice === current?.apiApp ? current.api : ""}
            />
          </label>
        </>
      ) : null}
      <p className="hint">
        Only running processes with a matching API in this environment are
        listed. For a dedicated site port or domain, use an external URL.
      </p>
    </fieldset>
  );
}
export type AppsSnapshot = {
  apps: Target[];
  address: string;
  paused: boolean;
  tls?: { automatic?: boolean };
};

type DeploySubmission = {
  form: FormData;
  existing: string;
  binding?: Approval;
};

function targetAddress(a: Target, snapshot?: AppsSnapshot) {
  return snapshot
    ? appAddress(a, snapshot.address, !!snapshot.tls, !!snapshot.tls?.automatic)
    : "";
}

function targetName(a: Target) {
  return a.displayName ? a.displayName + " (" + a.key + ")" : a.key;
}

function releaseSource(r?: Approval) {
  return r
    ? [r.source, r.repository, r.channel, r.version].join(" / ")
    : "Local configuration";
}

export function LiveReleases({
  env,
  release,
  snapshot,
}: {
  env: Environment;
  release: Approval;
  snapshot?: AppsSnapshot;
}) {
  const live =
    snapshot && !snapshot.paused
      ? snapshot.apps.filter((a) => {
          const current = a.activeRelease;
          return (
            a.healthy &&
            !a.stopping &&
            !a.scheduled &&
            !a.maintenance &&
            current &&
            current.source === release.source &&
            current.repository === release.repository &&
            current.channel === release.channel &&
            current.component === release.component &&
            current.variant === release.variant &&
            current.sha256 === release.sha256 &&
            current.version === release.version
          );
        })
      : [];
  return (
    <>
      {live.map((a) => {
        const url = targetAddress(a, snapshot);
        return (
          <section key={a.key} className="release">
            <strong>Currently live on {targetName(a)}</strong>
            <div className="actions">
              <button
                onClick={() =>
                  navigateRoute({
                    section: "Environments",
                    environment: env.key,
                    application: a.key,
                    view: "",
                  })
                }
              >
                Manage {a.key}
              </button>
              {url && (
                <a href={url} target="_blank" rel="noreferrer">
                  {url}
                </a>
              )}
            </div>
            <details>
              <summary>Deployment history for {a.key}</summary>
              {a.history?.map((h) => (
                <p key={h.id}>
                  {h.release?.version ?? "Local application"} ·{" "}
                  {new Date(h.installed).toLocaleString()} · {h.actor}
                </p>
              ))}
            </details>
          </section>
        );
      })}
    </>
  );
}

function DeploymentForm({
  session,
  env,
  release,
  app,
  rollback,
  kind,
  compatibility,
  available,
  action,
  titleId,
  descriptionId,
  deployPending,
  deployError,
  onDeploy,
  onInspectingChange,
  onClose,
}: {
  session: Session;
  env: Environment;
  release: Approval;
  app?: string;
  rollback?: number;
  kind: string;
  compatibility?: Compatibility;
  available: string[];
  action: string;
  titleId: string;
  descriptionId: string;
  deployPending: boolean;
  deployError: Error | null;
  onDeploy: (submission: DeploySubmission) => void;
  onInspectingChange: (pending: boolean) => void;
  onClose: () => void;
}) {
  const [existing, select] = useState(app ?? "");
  const base = "environments/" + env.key;
  const targets = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () => api<AppsSnapshot>(base + "/apps"),
  });
  const snapshot = targets.data;
  const address = (a: Target) => targetAddress(a, snapshot);
  const processRelease = kind === "process";
  const target = snapshot?.apps.find((a) => a.key === existing);
  const binding = app ? release : target?.desired?.release;
  const inspect = useMutation({
    mutationFn: (form: FormData) =>
      api<{ defaults: Defaults | null }>(
        base + "/deploy",
        {
          ...release,
          required: binding
            ? (binding.required ?? [])
            : form.getAll("required"),
          app: existing,
          inspectDefaults: true,
        },
        session.csrf,
      ),
  });
  useLayoutEffect(() => {
    onInspectingChange(inspect.isPending);
    return () => onInspectingChange(false);
  }, [inspect.isPending, onInspectingChange]);
  const defaults = inspect.data?.defaults;
  const fields = defaults
    ? [
        ["path", "Executable", target?.desired?.path, defaults.path],
        [
          "args",
          "Arguments",
          JSON.stringify(target?.desired?.args ?? []),
          defaults.args && JSON.stringify(defaults.args),
        ],
        [
          "workingDir",
          "Working directory",
          target?.desired?.workingDir || "Package root",
          defaults.workingDir === "" ? "Package root" : defaults.workingDir,
        ],
        [
          "readiness",
          "Readiness",
          (target?.desired?.probe || "http") +
            " " +
            (target?.desired?.health ?? ""),
          defaults.probe || defaults.health
            ? (defaults.probe || "http") + " " + (defaults.health ?? "")
            : undefined,
        ],
        [
          "parallel",
          "Parallel instances",
          target?.desired?.parallel ? "Allow" : "Disable",
          defaults.compatibility
            ? defaults.compatibility.parallel
              ? "Allow"
              : "Disable"
            : undefined,
        ],
      ]
    : [];
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onDeploy({ form: new FormData(e.currentTarget), existing, binding });
      }}
    >
      <div className="dialog-header">
        <div className="titlebar">
          <h2 id={titleId}>{action}</h2>
          <button
            type="button"
            aria-label="Close"
            disabled={deployPending || inspect.isPending}
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>
        <TargetNodeBadge />
      </div>
      <p id={descriptionId}>
        {env.name} · {release.component} {release.variant} · {release.version}
      </p>
      <div className="release">
        <strong>
          {release.source} / {release.repository} / {release.channel}
        </strong>
        <code>Commit {release.commit}</code>
        <code>SHA-256 {release.sha256}</code>
        {compatibility?.api && <span>API · {compatibility.api}</span>}
      </div>
      {!app ? (
        <label>
          Destination
          <select
            required={processRelease}
            value={existing}
            onChange={(e) => {
              inspect.reset();
              select(e.target.value);
            }}
          >
            <option value="">
              {processRelease ? "Select a configured process" : "New site"}
            </option>
            {targets.data?.apps
              .filter((a) => {
                const r = a.desired?.release;
                return (
                  a.kind === kind &&
                  (!r ||
                    (r.source === release.source &&
                      r.repository === release.repository &&
                      r.channel === release.channel &&
                      r.component === release.component &&
                      r.variant === release.variant))
                );
              })
              .map((a) => (
                <option value={a.key} key={a.key}>
                  {targetName(a)} · {address(a) || "No public URL"} ·{" "}
                  {releaseSource(a.activeRelease ?? a.desired?.release)}
                </option>
              ))}
          </select>
        </label>
      ) : (
        <p>Application · {app}</p>
      )}
      {target && (
        <section className="release">
          <strong>
            {env.name} / {targetName(target)}
          </strong>
          <span>{address(target) || "No public URL"}</span>
          <span>
            Before ·{" "}
            {releaseSource(target.activeRelease ?? target.desired?.release)}
            {!target.running ? " (stopped)" : ""}
          </span>
          <span>After · {releaseSource(release)}</span>
          {!processRelease && !target.desired?.release && (
            <p>
              The package replaces the local site on this route. The original
              folder remains on disk.
            </p>
          )}
        </section>
      )}
      {binding ? (
        binding.required?.length ? (
          <p>Also required · {binding.required.join(", ")}</p>
        ) : null
      ) : (
        available.length > 0 && (
          <fieldset>
            <legend>Also require matching releases in</legend>
            <p className="hint">
              Optional. A missing grant, version or checksum match will block
              deployment.
            </p>
            {available.map((repo) => (
              <label className="toggle" key={repo}>
                <input type="checkbox" name="required" value={repo} />
                {repo}
              </label>
            ))}
          </fieldset>
        )
      )}
      {processRelease ? (
        <fieldset key={existing}>
          <legend>Process checks</legend>
          {!existing ? (
            <p>
              First add an HTTP process with a trusted executable and an
              argument such as <code>{"{release}/server.js"}</code>.
            </p>
          ) : (
            <>
              <code>
                {target?.desired?.path} {target?.desired?.args?.join(" ")}
              </code>
              <p>Readiness path · {target?.desired?.health}</p>
              {session.global && !rollback && (
                <>
                  <button
                    type="button"
                    disabled={inspect.isPending || deployPending}
                    onClick={(event) => {
                      const form = event.currentTarget.form;
                      if (form) {
                        onInspectingChange(true);
                        inspect.mutate(new FormData(form));
                      }
                    }}
                  >
                    {inspect.isPending
                      ? "Verifying package…"
                      : "Inspect package defaults"}
                  </button>
                  <Feedback error={inspect.error} />
                  {defaults === null && (
                    <p>This package has no application defaults.</p>
                  )}
                  {defaults && (
                    <fieldset>
                      <legend>Use selected package settings</legend>
                      <p className="hint">
                        Unchecked settings keep the current values. Verify the
                        program and arguments before deploying.
                      </p>
                      {fields.map(
                        ([key, label, current, next]) =>
                          next !== undefined && (
                            <label key={key}>
                              <span>
                                <input
                                  type="checkbox"
                                  name="useDefaults"
                                  value={key}
                                />{" "}
                                {label}
                              </span>
                              <code>Current · {current}</code>
                              <code>Package · {next}</code>
                            </label>
                          ),
                      )}
                      {defaults.port && <p>Port · assigned by the launcher</p>}
                      {defaults.requiredVariables?.length ? (
                        <p>
                          Required variables ·{" "}
                          {defaults.requiredVariables.join(", ")}
                        </p>
                      ) : null}
                    </fieldset>
                  )}
                </>
              )}
              {!compatibility?.standalone && (
                <>
                  <label>
                    Current database schema version
                    <input
                      type="number"
                      name="schema"
                      min={compatibility?.minimumSchema || 1}
                      max={compatibility?.maximumSchema || undefined}
                      required={!!compatibility}
                    />
                  </label>
                  {compatibility ? (
                    compatibility.minimumSchema ||
                    compatibility.maximumSchema ? (
                      <p>
                        Supported versions ·{" "}
                        {compatibility.minimumSchema &&
                        compatibility.maximumSchema
                          ? `${compatibility.minimumSchema} to ${compatibility.maximumSchema}`
                          : compatibility.minimumSchema
                            ? `${compatibility.minimumSchema} or newer`
                            : `up to ${compatibility.maximumSchema}`}
                      </p>
                    ) : null
                  ) : (
                    <p>Leave blank for standalone releases.</p>
                  )}
                  <label className="toggle">
                    <input
                      type="checkbox"
                      name="databaseReady"
                      required={!!compatibility}
                    />
                    I verified the connection and schema for this environment
                  </label>
                </>
              )}
              {target?.running &&
                (!target.parallel ||
                  !compatibility?.parallel ||
                  !!defaults) && (
                  <label className="toggle">
                    <input type="checkbox" name="downtime" />
                    Allow downtime if this update needs a maintenance swap
                  </label>
                )}
            </>
          )}
          <p className="hint">
            Only deploy trusted code. It runs as the launcher user with assigned
            secrets. The launcher does not inspect the database.
          </p>
        </fieldset>
      ) : !existing ? (
        <>
          <label>
            Application key
            <KeyField name="app" placeholder="site" />
          </label>
          {!compatibility?.api && (
            <label>
              Public API URL (optional)
              <PublicAPI />
            </label>
          )}
          <label className="toggle">
            <input type="checkbox" name="spa" />
            Serve index.html for deep links
          </label>
        </>
      ) : (
        <p>This switches the selected site after verification.</p>
      )}
      {!processRelease && session.global && !rollback && compatibility?.api && (
        <APIEndpoint
          key={existing}
          targets={targets.data?.apps ?? []}
          site={target}
          version={compatibility.api}
        />
      )}
      {!processRelease && (
        <p className="hint">
          Only deploy trusted standalone sites. This action publishes the
          selected files and leaves databases unchanged.
        </p>
      )}
      <QueryState
        isPending={targets.isPending}
        isFetching={targets.isFetching}
        error={targets.error}
        data={targets.data}
        dataUpdatedAt={targets.dataUpdatedAt}
        refetch={targets.refetch}
        loadingLabel="Loading deployment targets…"
      >
        {() => null}
      </QueryState>
      <Feedback error={deployError} />
      <button
        className="primary"
        disabled={
          deployPending ||
          inspect.isPending ||
          !!targets.error ||
          (!!existing && !target) ||
          (processRelease && !target)
        }
      >
        {deployPending
          ? "Verifying package…"
          : rollback
            ? "Confirm rollback"
            : processRelease
              ? existing
                ? "Deploy process to " + existing
                : "Deploy process"
              : target
                ? "Replace site " + targetName(target)
                : "Deploy site"}
      </button>
    </form>
  );
}

export type DeploymentProps = {
  session: Session;
  env: Environment;
  release: Approval;
  app?: string;
  context?: string;
  rollback?: number;
  kind: string;
  compatibility?: Compatibility;
  apply?: boolean;
  available?: string[];
};
export function Deployment({
  session,
  env,
  release,
  app,
  context,
  rollback,
  kind,
  compatibility,
  apply,
  available = [],
  openRequest,
  onPendingChange,
}: DeploymentProps & {
  openRequest?: number;
  onPendingChange?: (pending: boolean) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, toggle] = useState(false);
  const [inspecting, setInspecting] = useState(false);
  const base = "environments/" + env.key;
  const processRelease = kind === "process";
  const deploy = useMutation({
    mutationFn: async ({ form, existing, binding }: DeploySubmission) => {
      const key = existing || String(form.get("app"));
      await api(
        base + "/deploy",
        {
          ...release,
          required: binding
            ? (binding.required ?? [])
            : form.getAll("required"),
          app: key,
          create: !existing && !processRelease,
          downtime: form.has("downtime"),
          useDefaults: form.getAll("useDefaults"),
          databaseReady: form.has("databaseReady"),
          schema: Number(form.get("schema")),
          rollback: rollback ?? 0,
          spa: form.has("spa"),
          api: form.get("api") ?? "",
          apiApp: form.get("apiApp") ?? "",
          externalApiVersion: form.get("externalApiVersion") ?? "",
        },
        session.csrf,
      );
      return { key, version: release.version, sha: release.sha256 };
    },
    onSuccess: async () => {
      dialog.current?.close();
      await Promise.all([
        queries.invalidateQueries({ queryKey: ["apps", env.key] }),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  const action = deploymentAction({ apply, rollback, app });
  const openDialog = () => {
    deploy.reset();
    setInspecting(false);
    toggle(true);
    if (!dialog.current?.open) {
      dialog.current?.showModal();
    }
  };
  const openDialogRef = useRef(openDialog);
  openDialogRef.current = openDialog;
  useEffect(() => {
    if (!openRequest) return;
    openDialogRef.current();
  }, [openRequest]);
  useEffect(() => {
    onPendingChange?.(deploy.isPending);
  }, [deploy.isPending, onPendingChange]);
  return (
    <>
      {openRequest === undefined &&
        (context ? (
          <RowActionButton
            context={context}
            disabled={deploy.isPending}
            onClick={openDialog}
          >
            {action}
          </RowActionButton>
        ) : (
          <button disabled={deploy.isPending} onClick={openDialog}>
            {action}
          </button>
        ))}
      {deploy.data?.sha === release.sha256 && (
        <p role="status">
          Installed {deploy.data.version} on {deploy.data.key} ·{" "}
          {new Date(deploy.submittedAt).toLocaleTimeString()}
        </p>
      )}
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={deploy.isPending || inspecting}
        onClose={() => {
          setInspecting(false);
          toggle(false);
        }}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <DeploymentForm
              session={session}
              env={env}
              release={release}
              app={app}
              rollback={rollback}
              kind={kind}
              compatibility={compatibility}
              available={available}
              action={action}
              titleId={titleId}
              descriptionId={descriptionId}
              deployPending={deploy.isPending}
              deployError={deploy.error}
              onDeploy={(submission) => deploy.mutate(submission)}
              onInspectingChange={setInspecting}
              onClose={() => dialog.current?.close()}
            />
          )
        }
      </ModalDialog>
    </>
  );
}
