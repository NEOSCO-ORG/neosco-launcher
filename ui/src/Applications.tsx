import { useLauncherContext } from "./LauncherContext";
import { ProcessVariables, readVariables } from "./ProcessVariables";
import { KeyField, VariableName, PublicAPI, HealthPath } from "./FormFields";
import { desktop } from "./SignIn";
import { navigateRoute, useLauncherRoute } from "./navigation";
import { EnvironmentControls } from "./EnvironmentControls";
import { Supervision, type Policy, type Recovery } from "./Supervision";
import { Executable, RuntimeEditor } from "./Runtimes";
import { Maintenance, type WindowEntry } from "./Maintenance";
import { Grants } from "./SharedSecrets";
import { appAddress } from "./appAddress";
import { DeploymentTrigger } from "./DeploymentTrigger";
import type { HistoryEntry, Approval } from "./Deployment";
import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink, Plus, X } from "lucide-react";
import { api, ApiError, queries, type Environment, type Session } from "./api";
import { ModalDialog } from "./ModalDialog";
import {
  ConfirmDialog,
  Feedback,
  LiveUpdateControl,
  QueryState,
  RowActionButton,
  StatusRegion,
  TargetNodeBadge,
  useDestructiveConfirm,
} from "./shared";

type LogPolicy = { sizeMiB: number; retain: number; compress: boolean };
type Config = {
  workingDir?: string;
  variables?: Record<string, string>;
  dataDir?: string;
  logging?: LogPolicy;
  parallel?: boolean;
  release?: Approval;
  args?: string[];
  probe?: string;
  health?: string;
  kind: string;
  path: string;
  api?: string;
  spa?: boolean;
};
type Route = {
  port: number;
  environment: string;
  app: string;
  alias: string;
  domain: string;
  canonical?: string;
  default: boolean;
};
type App = {
  displayName?: string;
  desiredState: string;
  observedState: string;
  probe?: string;
  stopSignals?: boolean;
  supervision?: Policy;
  residentBytes?: number;
  recovery?: Recovery;
  portReady: boolean;
  tlsDomain?: string;
  route: Route;
  parallel: boolean;
  version?: string;
  history?: HistoryEntry[];
  installedUnchanged?: boolean;
  retainArtifacts?: number;
  secrets?: string[];
  fileVariables?: string[];
  key: string;
  prefix: string;
  kind: string;
  running: boolean;
  stopping?: boolean;
  resumeRequested?: boolean;
  maintenance: boolean;
  scheduled: boolean;
  waiting: boolean;
  healthy: boolean;
  pending: boolean;
  desired?: Config;
};
type Props = { session: Session; env: Environment };
const endpoint = (env: Environment) => "environments/" + env.key + "/apps";
const refresh = (env: Environment) =>
  queries.invalidateQueries({ queryKey: ["apps", env.key] });
function RouteEditor({
  session,
  env,
  route,
  reservedPorts,
  context,
}: Props & { route: Route; reservedPorts?: string; context?: string }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [needsHost, setNeedsHost] = useState(false);
  const save = useMutation({
    mutationFn: (fields: FormData) =>
      api(
        "environments/" + env.key + "/route",
        {
          app: route.app,
          port: Number(fields.get("port")),
          alias: fields.get("alias"),
          domain: fields.get("domain"),
          canonical: fields.get("canonical"),
          default: fields.has("default"),
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await refresh(env);
    },
  });
  return (
    <>
      {route.app ? (
        <RowActionButton
          context={context || route.app}
          onClick={() => {
            save.reset();
            setNeedsHost(!!route.canonical && route.canonical !== "off");
            setOpen(true);
            dialog.current?.showModal();
          }}
        >
          Route
        </RowActionButton>
      ) : (
        <button
          type="button"
          onClick={() => {
            save.reset();
            setNeedsHost(!!route.canonical && route.canonical !== "off");
            setOpen(true);
            dialog.current?.showModal();
          }}
        >
          Environment route
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={save.isPending}
        onClose={() => setOpen(false)}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <form
              key={JSON.stringify(route)}
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(new FormData(e.currentTarget));
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>Public route</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={save.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    <X size={16} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              <p className="hint" id={descriptionId}>
                Changing this route takes effect immediately. The internal key
                remains {route.app || env.key}.
              </p>
              <label>
                Public alias
                <KeyField reserved name="alias" defaultValue={route.alias} />
              </label>
              <label>
                {needsHost
                  ? "Hostname (required for this action)"
                  : "Hostname (optional)"}
                <input
                  name="domain"
                  required={needsHost}
                  pattern={String.raw`(?![0-9]+(?:\.[0-9]+){3}\.?$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.?`}
                  maxLength={253}
                  title="Enter a hostname such as app.example.test without a scheme, port or path."
                  placeholder="app.example.test"
                  defaultValue={route.domain}
                />
              </label>
              <label>
                Path-alias requests
                <select
                  name="canonical"
                  onChange={(e) => setNeedsHost(e.target.value !== "off")}
                  defaultValue={route.canonical || "off"}
                >
                  <option value="off">Serve through path alias</option>
                  <option value="redirect">Redirect to primary domain</option>
                  <option value="not-found">Return 404</option>
                </select>
              </label>
              <p className="hint">
                Redirect and return 404 require a hostname. They apply to
                requests using an alias or fallback address. The primary domain
                still serves the application.
              </p>
              {route.app && (
                <>
                  <label>
                    Dedicated port (optional)
                    <input
                      name="port"
                      type="number"
                      min={1024}
                      max={65535}
                      defaultValue={route.port || ""}
                    />
                  </label>
                  <p className="hint">
                    Serve this application at the root of a separate loopback
                    address. Use a port outside the reserved range
                    {reservedPorts && " " + reservedPorts}. Clear the field to
                    remove this listener.
                  </p>
                </>
              )}
              <label className="toggle">
                <input
                  type="checkbox"
                  name="default"
                  defaultChecked={route.default}
                />
                Default{" "}
                {route.app
                  ? "application in this environment"
                  : "environment on this listener"}
              </label>
              <p className="hint">
                {route.app
                  ? "The default application receives unmatched paths within this environment."
                  : "The default environment handles unmatched paths on the shared address."}
              </p>
              <Feedback error={save.error} />
              <button className="primary" disabled={save.isPending}>
                Save route
              </button>
            </form>
          )
        }
      </ModalDialog>
    </>
  );
}
function SiteDirectory({
  initial,
  error,
  clear,
}: {
  initial?: string;
  error?: string;
  clear: () => void;
}) {
  const errorId = useId();
  const local = !useLauncherRoute().launcher && desktop;
  const [path, setPath] = useState(initial ?? "");
  const [touched, touch] = useState(false);
  const [picking, setPicking] = useState(false);
  const pickTimer = useRef<number | undefined>(undefined);
  const input = useRef<HTMLInputElement>(null);
  const invalid = !/^(?:\/|[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+)/.test(path);
  const showError = Boolean(error || (invalid && touched));
  useEffect(() => {
    return () => {
      if (pickTimer.current !== undefined)
        window.clearTimeout(pickTimer.current);
    };
  }, []);
  useEffect(() => {
    if (!local) return;
    const receive = (e: Event) => {
      if (
        input.current?.closest("dialog[open]") &&
        e instanceof CustomEvent &&
        typeof e.detail === "string"
      ) {
        setPicking(false);
        if (pickTimer.current !== undefined) {
          window.clearTimeout(pickTimer.current);
          pickTimer.current = undefined;
        }
        setPath(e.detail);
        touch(true);
        clear();
      }
    };
    window.addEventListener("neosco-site-folder", receive);
    return () => window.removeEventListener("neosco-site-folder", receive);
  }, [local, clear]);
  useEffect(() => {
    input.current?.setCustomValidity(
      invalid ? "Enter an absolute folder path." : "",
    );
    if (error) input.current?.focus();
  }, [invalid, error]);
  return (
    <>
      <label>
        Site directory
        <input
          required
          name="path"
          ref={input}
          value={path}
          aria-invalid={showError || undefined}
          aria-describedby={showError ? errorId : undefined}
          onInvalid={(e) => {
            e.preventDefault();
            touch(true);
            const field = e.currentTarget;
            if (!field.form || field.form.querySelector(":invalid") === field)
              field.focus();
          }}
          onChange={(e) => {
            setPath(e.target.value);
            touch(true);
            clear();
          }}
          placeholder="Absolute path to the built site"
        />
      </label>
      {local && (
        <button
          type="button"
          disabled={picking}
          onClick={() => {
            setPicking(true);
            if (pickTimer.current !== undefined)
              window.clearTimeout(pickTimer.current);
            pickTimer.current = window.setTimeout(() => {
              setPicking(false);
              pickTimer.current = undefined;
            }, 800);
            location.assign("/neosco-launcher/desktop/choose-folder");
          }}
        >
          Choose folder…
        </button>
      )}
      {showError ? (
        <p id={errorId} role="alert" className="error">
          {error ||
            "Use the full folder path on the launcher host, such as /srv/site or C:\\Sites\\Public."}
        </p>
      ) : null}
    </>
  );
}
function Editor({ session, env, app }: Props & { app?: App }) {
  const [open, setOpen] = useState(false);
  const { offline } = useLauncherContext();
  const [probe, setProbe] = useState(app?.desired?.probe || "http");
  const [kind, setKind] = useState(app?.kind ?? "static");
  const dialog = useRef<HTMLDialogElement>(null);
  const editorId = useId();
  const save = useMutation({
    mutationFn: (form: FormData) =>
      api(
        endpoint(env),
        {
          create: !app,
          key: app?.key ?? form.get("key"),
          config:
            kind === "process"
              ? {
                  kind,
                  path: form.get("path"),
                  logging: app?.desired?.logging,
                  workingDir: form.get("workingDir"),
                  variables: readVariables(form),
                  dataDir: form.get("dataDir"),
                  probe,
                  health: form.get("health") ?? "",
                  parallel: form.has("parallel"),
                  args: String(form.get("args") ?? "")
                    .split(/\r?\n/)
                    .filter(Boolean),
                }
              : {
                  kind,
                  path: form.get("path"),
                  api: form.get("api"),
                  spa: form.has("spa"),
                },
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await Promise.all([
        refresh(env),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  return (
    <>
      {app ? (
        <RowActionButton
          context={app.displayName || app.key}
          onClick={() => {
            setKind(app.kind ?? "static");
            setProbe(app.desired?.probe || "http");
            save.reset();
            setOpen(true);
            dialog.current?.showModal();
          }}
        >
          Settings
        </RowActionButton>
      ) : (
        <button
          type="button"
          className="primary"
          disabled={offline}
          onClick={() => {
            setKind("static");
            setProbe("http");
            save.reset();
            setOpen(true);
            dialog.current?.showModal();
          }}
        >
          <Plus size={17} />
          New application
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        preventCancel={save.isPending}
        onClose={() => setOpen(false)}
      >
        {({ titleId }) =>
          open && (
            <form
              key={editorId}
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(new FormData(e.currentTarget));
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>{app ? app.key : "New application"}</h2>
                  <button
                    aria-label="Close"
                    type="button"
                    disabled={save.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    <X size={18} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              {!app && (
                <label>
                  Application key
                  <KeyField
                    name="key"
                    placeholder="Example · site"
                    emptyMessage="Enter an application key."
                  />
                </label>
              )}
              {!app && (
                <label>
                  Application type
                  <select
                    value={kind}
                    onChange={(e) => setKind(e.target.value)}
                  >
                    <option value="static">Static site</option>
                    <option value="process">Process</option>
                  </select>
                </label>
              )}
              {kind === "process" ? (
                <>
                  <Executable path={app?.desired?.path} />
                  <label>
                    Working directory (optional)
                    <input
                      name="workingDir"
                      defaultValue={app?.desired?.workingDir}
                      placeholder="Executable or package directory"
                    />
                  </label>
                  <label>
                    Data directory (optional)
                    <input
                      name="dataDir"
                      defaultValue={app?.desired?.dataDir}
                      placeholder="Existing absolute path"
                    />
                  </label>
                  <ProcessVariables
                    key={editorId}
                    initial={app?.desired?.variables}
                  />
                  <label>
                    Arguments (one per line)
                    <textarea
                      rows={3}
                      name="args"
                      spellCheck={false}
                      onInput={(e) =>
                        e.currentTarget.setCustomValidity(
                          e.currentTarget.value.split("\n").filter(Boolean)
                            .length > 128
                            ? "Use at most 128 arguments, one per line."
                            : "",
                        )
                      }
                      defaultValue={app?.desired?.args?.join("\n")}
                    />
                  </label>
                  <p className="hint">
                    Runs as the launcher user. Arguments support{" "}
                    <code>
                      {"{port} {environment} {app} {data} {basePath}"}
                    </code>
                    . For a package, supply an argument like{" "}
                    <code>{"{release}/server.js"}</code> and deploy from Release
                    sources. Do not include secrets.
                  </p>
                  <label>
                    Health check
                    <select
                      value={probe}
                      onChange={(e) => setProbe(e.target.value)}
                    >
                      <option value="http">HTTP response</option>
                      <option value="tcp">TCP connection</option>
                      <option value="process">
                        Process only · background worker
                      </option>
                    </select>
                  </label>
                  {probe === "http" ? (
                    <label>
                      Health path
                      <HealthPath defaultValue={app?.desired?.health || "/"} />
                    </label>
                  ) : (
                    <p className="hint">
                      {probe === "tcp"
                        ? "Checks that the port accepts connections. Public requests still use HTTP."
                        : "Checks process identity only. Workers do not serve public requests."}
                    </p>
                  )}
                  <label className="toggle">
                    <input
                      type="checkbox"
                      name="parallel"
                      defaultChecked={app?.desired?.parallel}
                    />
                    Safe to run two instances at once
                  </label>
                  <p className="hint">
                    Enable only if concurrent instances can safely share their
                    data and background jobs.
                  </p>
                </>
              ) : (
                <>
                  <SiteDirectory
                    initial={app?.desired?.path}
                    error={
                      save.error instanceof ApiError &&
                      save.error.code === "site-path"
                        ? save.error.message
                        : undefined
                    }
                    clear={save.reset}
                  />
                  <p className="hint">
                    Choose a directory containing only public files and an
                    index.html.
                  </p>
                  <label>
                    Public API URL (optional)
                    <PublicAPI defaultValue={app?.desired?.api} />
                  </label>
                  <label className="toggle">
                    <input
                      type="checkbox"
                      name="spa"
                      defaultChecked={app?.desired?.spa}
                    />
                    Serve index.html for deep links
                  </label>
                </>
              )}
              <p className="hint">
                {app?.version
                  ? "Review and deploy to apply changes to this package."
                  : app?.running
                    ? kind === "process"
                      ? app.parallel
                        ? "Reload after saving to apply changes."
                        : "Stop and start to apply these changes."
                      : "Changes take effect on reload."
                    : "This application stays stopped until you start it."}
              </p>
              <Feedback
                error={
                  save.error instanceof ApiError &&
                  save.error.code === "site-path"
                    ? null
                    : save.error
                }
              />
              <button className="primary" disabled={save.isPending}>
                {app ? "Save settings" : "Create application"}
              </button>
            </form>
          )
        }
      </ModalDialog>
    </>
  );
}

function Secrets({ env, app, session }: Props & { app: App }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const triggerButton = useRef<HTMLButtonElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const exists = app.secrets?.includes(name);
  const save = useMutation({
    gcTime: 0,
    mutationFn: (data: FormData) =>
      api(
        endpoint(env) + "/" + app.key + "/secrets",
        {
          name,
          value: data.get("value"),
          file: data.has("file"),
          clear: data.get("operation") === "clear",
        },
        session.csrf,
      ),
    onSuccess: async () => {
      setConfirmRevoke(false);
      dialog.current?.close();
      await refresh(env);
    },
  });
  return (
    <>
      <RowActionButton
        ref={triggerButton}
        context={app.displayName || app.key}
        onClick={() => {
          save.reset();
          setName("");
          setOpen(true);
          dialog.current?.showModal();
        }}
      >
        Secrets ({app.secrets?.length ?? 0})
      </RowActionButton>
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={save.isPending}
        onClose={() => {
          setConfirmRevoke(false);
          setOpen(false);
          if (!save.isPending) save.reset();
        }}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <form
              ref={form}
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(
                  new FormData(e.currentTarget, e.nativeEvent.submitter),
                );
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>Process secrets</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={save.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    <X size={16} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              <p className="hint" id={descriptionId}>
                Only {env.key}/{app.key} receives these variables.{" "}
                {app.running
                  ? "The running process keeps its current values until you stop and start it."
                  : "Changes apply at the next start."}
              </p>
              {app.secrets?.length ? (
                <div className="flex flex-wrap gap-2">
                  {app.secrets.map((item) => (
                    <button
                      key={item}
                      type="button"
                      onClick={() => setName(item)}
                    >
                      {item}
                    </button>
                  ))}
                </div>
              ) : null}
              <label>
                Variable name
                <VariableName
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="APP_SECRET"
                />
              </label>
              <label>
                Secret value
                <input
                  key={name}
                  name="value"
                  type="password"
                  required={!exists}
                  autoComplete="new-password"
                  placeholder={
                    exists
                      ? "Leave blank to keep the current value"
                      : "Enter a single-line value"
                  }
                />
              </label>
              <label className="toggle">
                <input
                  key={"mode-" + name}
                  type="checkbox"
                  name="file"
                  defaultChecked={app.fileVariables?.includes(name)}
                />
                Pass a protected file path in this variable
              </label>
              <Feedback error={confirmRevoke ? null : save.error} />
              <button className="primary" disabled={save.isPending}>
                {exists ? "Replace secret" : "Assign secret"}
              </button>
              {exists && (
                <button
                  type="button"
                  disabled={save.isPending}
                  onClick={() => {
                    save.reset();
                    setConfirmRevoke(true);
                  }}
                >
                  Revoke secret
                </button>
              )}
            </form>
          )
        }
      </ModalDialog>
      <ConfirmDialog
        open={confirmRevoke}
        title={`Revoke secret ${name}?`}
        fallbackFocusRef={triggerButton}
        impact={
          <p>
            Remove <code>{name}</code> from{" "}
            <strong>
              {env.key}/{app.key}
            </strong>
            .{" "}
            {app.running
              ? "The running process keeps its current value until you reload or restart it."
              : "This variable will no longer be provided at the next start."}
          </p>
        }
        confirmLabel="Revoke secret"
        isPending={save.isPending}
        error={save.error}
        onClose={() => {
          save.reset();
          setConfirmRevoke(false);
        }}
        onConfirm={() => {
          const data = form.current
            ? new FormData(form.current)
            : new FormData();
          data.set("operation", "clear");
          save.mutate(data);
        }}
      />
    </>
  );
}
function LogSettings({ env, app, session }: Props & { app: App }) {
  const policy = app.desired?.logging ?? {
    sizeMiB: 50,
    retain: 5,
    compress: true,
  };
  const save = useMutation({
    mutationFn: (next: LogPolicy) =>
      api(endpoint(env) + "/" + app.key + "/logging", next, session.csrf),
    onSuccess: () => {
      confirm.clear();
      return refresh(env);
    },
  });
  const confirm = useDestructiveConfirm<LogPolicy>({
    shouldConfirm: (next) => next.retain < policy.retain,
    onExecute: (next) => save.mutate(next),
    onReset: () => save.reset(),
  });
  const appLabel = app.displayName || app.key;
  return (
    <details>
      <summary>
        Log rotation · {policy.sizeMiB} MiB · {policy.retain} archives
      </summary>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const data = new FormData(e.currentTarget);
          confirm.request({
            sizeMiB: Number(data.get("sizeMiB")),
            retain: Number(data.get("retain")),
            compress: data.has("compress"),
          });
        }}
        onChange={() => save.reset()}
      >
        <label>
          File size (MiB)
          <input
            type="number"
            name="sizeMiB"
            min={1}
            max={1024}
            required
            defaultValue={policy.sizeMiB}
          />
        </label>
        <label>
          Archives to keep
          <input
            type="number"
            name="retain"
            min={1}
            max={50}
            required
            defaultValue={policy.retain}
          />
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            name="compress"
            defaultChecked={policy.compress}
          />
          Compress new archives
        </label>
        <p className="hint">
          Changes take effect at the next process start. Reducing retention
          removes older archives at the next rotation.
        </p>
        <Feedback error={confirm.open ? null : save.error} />
        <button disabled={save.isPending}>Save log settings</button>
        <StatusRegion as="small">
          {save.isSuccess ? "Saved for the next start" : null}
        </StatusRegion>
      </form>
      <ConfirmDialog
        open={confirm.open}
        title={`Reduce log archive retention for ${appLabel}?`}
        targetContext={
          confirm.pending && (
            <p className="hint">
              Application:{" "}
              <strong>
                {env.name} / {appLabel}
              </strong>{" "}
              · {policy.retain} → {confirm.pending.retain} archives
            </p>
          )
        }
        impact={
          confirm.pending && (
            <p>
              Lowering log archive retention from{" "}
              <strong>{policy.retain}</strong> to{" "}
              <strong>{confirm.pending.retain}</strong> removes older log
              archives beyond this count at the next rotation. Changes take
              effect at the next process start.
            </p>
          )
        }
        confirmLabel="Reduce log retention"
        isPending={save.isPending}
        error={save.error}
        onClose={confirm.cancel}
        onConfirm={confirm.confirm}
      />
    </details>
  );
}
function DeleteApplication({ env, app, session }: Props & { app: App }) {
  const [open, setOpen] = useState(false);
  const remove = useMutation({
    mutationFn: (confirm: boolean) =>
      api(endpoint(env) + "/" + app.key + "/delete", { confirm }, session.csrf),
    onSuccess: async () => {
      setOpen(false);
      await Promise.all([
        refresh(env),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
  });
  return (
    <>
      <RowActionButton
        context={app.displayName || app.key}
        className="danger-action"
        onClick={() => {
          remove.reset();
          setOpen(true);
        }}
      >
        Delete
      </RowActionButton>
      <ConfirmDialog
        open={open}
        ariaLabel="Delete application"
        title={`Delete ${app.key} from ${env.name}`}
        isPending={remove.isPending}
        error={remove.error}
        checkboxLabel="I understand these launcher-managed records will be removed"
        confirmLabel="Confirm deletion"
        pendingLabel="Deleting…"
        confirmAriaLabel="Confirm deletion"
        danger
        onClose={() => setOpen(false)}
        onConfirm={() => remove.mutate(true)}
      >
        <p>
          This stops any running process and removes this application's
          configuration, public and dedicated routes, retained version records,
          launcher-managed release packages, log files, process secret
          assignments and shared-secret grants.
        </p>
        <p className="hint">
          Operator-owned site directories, executables, working and data
          directories, database files, backups, audit records and external
          database data are retained. This action cannot be undone.
        </p>
      </ConfirmDialog>
    </>
  );
}
function DisplayName({ env, app, session }: Props & { app: App }) {
  const save = useMutation({
    mutationFn: (name: string) =>
      api(endpoint(env) + "/" + app.key + "/label", { name }, session.csrf),
    onSuccess: () =>
      Promise.all([
        refresh(env),
        queries.invalidateQueries({ queryKey: ["overview"] }),
      ]),
  });
  const name = app.displayName ?? "";
  return (
    <details>
      <summary>Display name · {name || "Not set"}</summary>
      <form
        key={name}
        onChange={() => save.reset()}
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(
            String(new FormData(e.currentTarget).get("name") ?? "").trim(),
          );
        }}
      >
        <label>
          Display name (never used in routes)
          <input name="name" maxLength={80} defaultValue={name} />
        </label>
        <p className="hint">
          Presentation only. The internal key {app.key}, routes, ports,
          permissions and retained releases stay unchanged. Leave empty to
          clear.
        </p>
        <Feedback error={save.error} />
        <button disabled={save.isPending}>Save display name</button>
        <StatusRegion as="small">
          {save.isSuccess ? "Display name saved" : null}
        </StatusRegion>
      </form>
    </details>
  );
}
function Retention({ env, app, session }: Props & { app: App }) {
  const retain = app.retainArtifacts ?? 3;
  const save = useMutation({
    mutationFn: (keep: number) =>
      api(
        endpoint(env) + "/" + app.key + "/retention",
        { retain: keep },
        session.csrf,
      ),
    onSuccess: () => {
      confirm.clear();
      return refresh(env);
    },
  });
  const confirm = useDestructiveConfirm<number>({
    shouldConfirm: (keep) => keep < retain,
    onExecute: (keep) => save.mutate(keep),
    onReset: () => save.reset(),
  });
  const appLabel = app.displayName || app.key;
  return (
    <details>
      <summary>Version retention · {retain} versions</summary>
      <form
        key={retain}
        onChange={() => save.reset()}
        onSubmit={(e) => {
          e.preventDefault();
          confirm.request(Number(new FormData(e.currentTarget).get("retain")));
        }}
      >
        <label>
          Installed versions to retain
          <input
            type="number"
            name="retain"
            min={1}
            max={50}
            required
            defaultValue={retain}
          />
        </label>
        <p className="hint">
          Applies immediately to retained records and installed release
          directories. The active version always remains. Older versions beyond
          this count can no longer be selected for rollback.
        </p>
        <Feedback error={confirm.open ? null : save.error} />
        <button disabled={save.isPending}>Save version retention</button>
        <StatusRegion as="small">
          {save.isSuccess ? "Version retention saved" : null}
        </StatusRegion>
      </form>
      <ConfirmDialog
        open={confirm.open}
        title={`Reduce version retention for ${appLabel}?`}
        targetContext={
          <p className="hint">
            Application:{" "}
            <strong>
              {env.name} / {appLabel}
            </strong>{" "}
            · {retain} → {confirm.pending} versions
          </p>
        }
        impact={
          <p>
            Lowering version retention from <strong>{retain}</strong> to{" "}
            <strong>{confirm.pending}</strong> applies immediately to installed
            release directories and prunes older versions beyond this count.
            Pruned versions can no longer be selected for rollback. The active
            version always remains.
          </p>
        }
        confirmLabel="Reduce retention"
        isPending={save.isPending}
        error={save.error}
        onClose={confirm.cancel}
        onConfirm={confirm.confirm}
      />
    </details>
  );
}
function Logs({ env, app, session }: Props & { app: App }) {
  const [open, toggle] = useState(false);
  const [paused, setPaused] = useState(false);
  const logs = useQuery({
    queryKey: ["logs", env.key, app.key],
    queryFn: () =>
      api<{ text: string }>(endpoint(env) + "/" + app.key + "/logs"),
    enabled: open,
    refetchInterval: open && !paused ? 3000 : false,
    gcTime: 0,
  });
  const panelId = `logs-${env.key}-${app.key}`;
  const label = `${app.displayName || app.key} logs`;
  return (
    <div>
      <RowActionButton
        context={app.displayName || app.key}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => toggle(!open)}
      >
        {open ? "Hide logs" : "View logs"}
      </RowActionButton>
      <div id={panelId} hidden={!open}>
        {open && (
          <>
            <p className="hint">Latest 64 KiB of standard output and errors</p>
            <LiveUpdateControl
              paused={paused}
              onToggle={() => setPaused((p) => !p)}
              onRefresh={() => logs.refetch()}
              refreshing={logs.isFetching}
              updatedAt={logs.dataUpdatedAt}
            />
            <QueryState
              isPending={logs.isPending}
              isFetching={logs.isFetching}
              error={logs.error}
              data={logs.data}
              dataUpdatedAt={logs.dataUpdatedAt}
              refetch={logs.refetch}
              loadingLabel="Loading logs…"
              isEmpty={(d) => !d.text}
              empty={
                <pre className="output" role="region" aria-label={label}>
                  No output yet
                </pre>
              }
            >
              {(d) => (
                <pre className="output" role="region" aria-label={label}>
                  {d.text}
                </pre>
              )}
            </QueryState>
            {session.global && (
              <LogSettings env={env} app={app} session={session} />
            )}
          </>
        )}
      </div>
    </div>
  );
}
function RestartProcess({ session, env, app }: Props & { app: App }) {
  const [open, setOpen] = useState(false);
  const restart = useMutation({
    mutationFn: (downtime: boolean) =>
      api(
        endpoint(env) + "/" + app.key + "/restart",
        { downtime },
        session.csrf,
      ),
    onSuccess: async () => {
      await refresh(env);
      setOpen(false);
    },
    onError: () => refresh(env),
  });
  return (
    <>
      <RowActionButton
        context={app.displayName || app.key}
        disabled={restart.isPending}
        onClick={() => {
          restart.reset();
          setOpen(true);
        }}
      >
        Restart
      </RowActionButton>
      <ConfirmDialog
        open={open}
        ariaLabel="Restart process"
        title={`Restart ${app.key}`}
        checkboxLabel={
          app.parallel ? undefined : "I accept the service interruption"
        }
        confirmLabel="Restart current version"
        danger
        isPending={restart.isPending}
        error={restart.error}
        onClose={() => setOpen(false)}
        onConfirm={() => restart.mutate(!app.parallel)}
      >
        <p>
          Use the current settings and{" "}
          {app.version
            ? "installed version " + app.version
            : "local executable"}
          . Existing maintenance holds stay in place.
        </p>
        {app.parallel ? (
          <p>
            The launcher checks the replacement before switching traffic. A
            failed replacement leaves the current instance in place.
          </p>
        ) : (
          <p>
            The current process stops first. If startup fails, the application
            stays stopped under maintenance.
          </p>
        )}
      </ConfirmDialog>
    </>
  );
}
function applicationStatus(app: App, paused: boolean) {
  if (app.stopping) return "Stop pending";
  if (paused) {
    if (app.running) return "Stop incomplete";
    return app.resumeRequested ? "Awaiting environment start" : "Stopped";
  }
  if (app.waiting) return "Waiting for readiness";
  if (app.scheduled) return "Scheduled maintenance";
  if (app.maintenance) return "Maintenance";
  switch (app.observedState) {
    case "starting":
      return "Starting";
    case "checking":
      return "Checking readiness";
    case "failed":
      return "Failed";
    case "crash-loop":
      return "Crash loop";
    case "stopped":
      return "Stopped";
    case "running":
      return "Healthy";
    default:
      return "Unavailable";
  }
}

function applicationSeverity(
  app: App,
  paused: boolean,
): "healthy" | "warning" | "error" | "" {
  if (app.stopping) return "warning";
  if (paused) return app.running ? "error" : "warning";
  if (app.waiting || app.scheduled || app.maintenance) return "warning";
  switch (app.observedState) {
    case "running":
      return app.healthy ? "healthy" : "warning";
    case "starting":
    case "checking":
      return "warning";
    case "failed":
    case "crash-loop":
      return "error";
    case "stopped":
      return "";
    default:
      return "error";
  }
}

function Item({
  focused = false,
  app,
  env,
  session,
  address,
  secure,
  automatic,
  paused,
  reservedPorts,
}: Props & {
  focused?: boolean;
  app: App;
  address: string;
  secure: boolean;
  automatic: boolean;
  paused: boolean;
  reservedPorts?: string;
}) {
  const cardHeading = useRef<HTMLHeadingElement>(null);
  const [confirmPause, setConfirmPause] = useState(false);
  const remote = !!useLauncherRoute().launcher;
  const appDomain = !!app.tlsDomain && app.tlsDomain === app.route.domain;
  const publicURL = appAddress(app, address, secure, automatic);
  const actions = useMutation({
    mutationFn: (action: string) =>
      api(endpoint(env) + "/" + app.key + "/" + action, {}, session.csrf),
    onSuccess: () => refresh(env),
  });
  const stopConfirm = useDestructiveConfirm<"stop" | "retry-stop">({
    onExecute: () =>
      actions.mutate("stop", {
        onSuccess: () => stopConfirm.clear(),
      }),
    onReset: () => actions.reset(),
  });
  const appContext = app.displayName || app.key;
  const change = (action: string, title: string) => (
    <RowActionButton
      context={appContext}
      className={action === "start" ? "primary" : undefined}
      disabled={actions.isPending || (!address && action === "start")}
      onClick={() => actions.mutate(action)}
    >
      {title}
    </RowActionButton>
  );
  const canControl =
    session.global ||
    ["operator", "admin"].includes(session.roles[env.key] ?? "");
  const worker = app.probe === "process";
  const failedWorker = worker && app.running && app.observedState === "failed";
  const canPause =
    !worker && canControl && app.running && !app.maintenance && !paused;
  useEffect(() => {
    if (confirmPause && !canPause) {
      setConfirmPause(false);
    }
  }, [confirmPause, canPause]);
  return (
    <article className="site">
      <div className="titlebar">
        <h2 ref={cardHeading} tabIndex={-1}>
          {focused ? (
            <span>
              {app.kind === "static" ? "Site" : "Process"} · {app.key}
            </span>
          ) : (
            <button
              className="app-link"
              title={"Manage " + app.key}
              onClick={() => navigateRoute({ application: app.key })}
            >
              {app.key}
            </button>
          )}{" "}
          {app.version && <small>· {app.version}</small>}
        </h2>
        <strong className={applicationSeverity(app, paused)}>
          {applicationStatus(app, paused)}
        </strong>
      </div>
      {!focused && app.displayName && <p className="hint">{app.displayName}</p>}
      <small>
        {app.version ? "Package" : "Local"} ·{" "}
        {app.kind === "static"
          ? "Static site"
          : app.probe === "process"
            ? "Worker"
            : "HTTP process"}{" "}
        {app.desiredState !== app.observedState && (
          <>
            · Desired {app.desiredState} · Observed {app.observedState}
          </>
        )}
      </small>
      {paused ? (
        <small>Environment traffic is paused</small>
      ) : app.stopping ? (
        <p>
          Traffic and recovery are paused. If the previous stop was interrupted,
          inspect the process and retry the stop.
        </p>
      ) : app.probe === "process" ? (
        <small>Background worker · No public route</small>
      ) : (
        <div className="flex gap-2 items-center flex-wrap">
          <code>{app.prefix}</code>
          {app.route.domain && <code>{app.route.domain}</code>}
          {app.route.default && <small>Default</small>}
          {app.route.port > 0 &&
            (app.portReady ? (
              app.running &&
              (!automatic || appDomain) &&
              (automatic || !remote) ? (
                <a
                  href={
                    (secure ? "https://" : "http://") +
                    (automatic ? app.tlsDomain + ":" : "127.0.0.1:") +
                    app.route.port +
                    "/"
                  }
                  target="_blank"
                  rel="noreferrer"
                >
                  Port {app.route.port}
                  <ExternalLink size={14} />
                </a>
              ) : (
                <small>Port {app.route.port}</small>
              )
            ) : (
              <span role="alert">
                Port {app.route.port} unavailable. Save the route to retry.
              </span>
            ))}
          {automatic && !publicURL && (
            <span role="alert">
              Assign an approved TLS hostname to this application or
              environment.
            </span>
          )}
          {automatic && app.route.port > 0 && !appDomain && (
            <span role="alert">
              The dedicated port needs an approved application hostname.
            </span>
          )}
          {app.running && address && publicURL && (
            <a href={publicURL} target="_blank" rel="noreferrer">
              {app.kind === "static" ? "Open site" : "Open application"}{" "}
              <ExternalLink size={14} />
            </a>
          )}
        </div>
      )}
      {app.residentBytes !== undefined && app.supervision && (
        <p>
          {app.residentBytes
            ? (app.residentBytes / 1048576).toFixed(1) + " MiB resident"
            : "Memory reading unavailable"}{" "}
          · Alert above {app.supervision.memoryMiB} MiB for{" "}
          {app.supervision.memorySeconds} seconds
        </p>
      )}
      {app.recovery?.blocked ? (
        <p role="alert">
          Crash loop · Automatic restarts paused after {app.recovery.attempts}{" "}
          attempts
        </p>
      ) : app.recovery?.due ? (
        <p>
          Next retry eligible at{" "}
          {new Date(app.recovery.due * 1000).toLocaleString()}
        </p>
      ) : app.supervision &&
        (app.supervision.crash ||
          app.supervision.unhealthy ||
          app.supervision.memoryRestart) ? (
        <p>
          Automatic recovery enabled · {app.recovery?.attempts ?? 0} of{" "}
          {app.supervision.limit} attempts used
        </p>
      ) : null}
      {failedWorker ? (
        <p role="alert">
          The worker failed. Logs can include output from an earlier run.{" "}
          {canControl &&
            "Stop the worker, then choose Start to retry with the latest settings."}
        </p>
      ) : (
        app.pending && (
          <p>
            {app.kind === "process" && !app.parallel
              ? "Pending restart"
              : "Pending reload"}
          </p>
        )
      )}
      <div className="app-controls">
        {canControl &&
          app.resumeRequested &&
          !app.running &&
          change("keep-stopped", "Keep stopped")}
        {canControl &&
          !paused &&
          (app.stopping ? (
            <RowActionButton
              context={appContext}
              disabled={actions.isPending}
              onClick={() => stopConfirm.request("retry-stop")}
            >
              Retry stop
            </RowActionButton>
          ) : app.running ? (
            <>
              {!failedWorker &&
                app.pending &&
                (app.version
                  ? session.global &&
                    app.desired?.release && (
                      <DeploymentTrigger
                        kind={app.kind}
                        session={session}
                        env={env}
                        app={app.key}
                        context={appContext}
                        release={app.desired.release}
                        apply
                      />
                    )
                  : (app.kind === "static" || app.parallel) &&
                    change("reload", "Reload"))}
              {!failedWorker &&
                !app.pending &&
                app.kind === "process" &&
                address && (
                  <RestartProcess app={app} env={env} session={session} />
                )}
              {app.maintenance
                ? change("resume", "Resume")
                : !worker && (
                    <RowActionButton
                      context={appContext}
                      disabled={actions.isPending}
                      onClick={() => {
                        actions.reset();
                        setConfirmPause(true);
                      }}
                    >
                      Pause public traffic now
                    </RowActionButton>
                  )}
              <RowActionButton
                context={appContext}
                disabled={actions.isPending}
                onClick={() => stopConfirm.request("stop")}
              >
                Stop
              </RowActionButton>
            </>
          ) : app.version && app.installedUnchanged ? (
            change("start", app.kind === "static" ? "Start site" : "Start")
          ) : app.version ? (
            session.global &&
            app.desired?.release && (
              <DeploymentTrigger
                kind={app.kind}
                env={env}
                session={session}
                release={app.desired.release}
                app={app.key}
                context={appContext}
              />
            )
          ) : app.desired && !app.desired.path ? (
            <span>
              Set a local path in Settings or deploy a compatible package from
              Release sources.
            </span>
          ) : app.desired?.args?.some((arg) => arg.includes("{release}")) ? (
            <span>Deploy from Release sources</span>
          ) : (
            change("start", app.kind === "static" ? "Start site" : "Start")
          ))}
        {canControl &&
          !paused &&
          !app.running &&
          (!worker || app.maintenance) && (
            <>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={app.maintenance}
                  disabled={actions.isPending}
                  onChange={(e) =>
                    actions.mutate(e.target.checked ? "hold" : "resume")
                  }
                />
                Keep traffic paused on start for {appContext}
              </label>
              <small>
                {app.maintenance
                  ? "Hold on · Traffic stays paused after start."
                  : "Hold off · Start reopens traffic unless scheduled downtime applies."}
              </small>
            </>
          )}
      </div>
      <ConfirmDialog
        open={confirmPause && canPause}
        ariaLabel="Pause public traffic"
        title={`Pause traffic to ${env.name} / ${app.key}?`}
        impact={
          <p>
            Visitors to {publicURL || app.prefix} will receive a maintenance
            response until you resume traffic. The application keeps running.
          </p>
        }
        confirmLabel="Pause traffic"
        danger
        isPending={actions.isPending}
        error={actions.error}
        onClose={() => {
          actions.reset();
          setConfirmPause(false);
        }}
        onConfirm={() =>
          actions.mutate("hold", {
            onSuccess: () => setConfirmPause(false),
          })
        }
      />
      <ConfirmDialog
        open={stopConfirm.open}
        title={
          stopConfirm.pending === "retry-stop"
            ? `Retry stop for ${env.name} / ${app.key}?`
            : `Stop ${env.name} / ${app.key}?`
        }
        fallbackFocusRef={cardHeading}
        targetContext={
          stopConfirm.pending === "retry-stop" ? (
            <p className="hint">
              Application:{" "}
              <strong>
                {env.name} / {appContext}
              </strong>{" "}
              · Stop interrupted
            </p>
          ) : undefined
        }
        impact={
          <p>
            {stopConfirm.pending === "retry-stop"
              ? `Retrying stop sends another shutdown signal to ${app.key} while traffic and recovery remain paused. Inspect the process before retrying if a previous stop did not complete.`
              : app.kind === "static"
                ? `Stopping ${app.key} will take ${publicURL || app.prefix} offline and visitors will receive a 503 response until you start it again.`
                : app.probe === "process"
                  ? `Stopping ${app.key} will terminate the running background worker process until you start it again.`
                  : `Stopping ${app.key} will terminate the running process and interrupt traffic to ${publicURL || app.prefix} until you start it again.`}
          </p>
        }
        checkboxLabel={
          stopConfirm.pending === "retry-stop"
            ? "I accept the application interruption"
            : undefined
        }
        confirmLabel={
          stopConfirm.pending === "retry-stop"
            ? "Confirm retry stop"
            : "Stop application"
        }
        isPending={actions.isPending}
        error={actions.error}
        onClose={stopConfirm.cancel}
        onConfirm={stopConfirm.confirm}
      />
      <Feedback
        error={stopConfirm.open || confirmPause ? null : actions.error}
      />
      {(session.global || session.roles[env.key] === "admin") && (
        <div className="app-settings">
          {session.global && !worker && (
            <RouteEditor
              session={session}
              env={env}
              route={app.route}
              reservedPorts={reservedPorts}
              context={appContext}
            />
          )}
          {app.kind === "process" &&
            (session.global || session.roles[env.key] === "admin") && (
              <Grants
                session={session}
                env={env}
                app={app.key}
                context={appContext}
              />
            )}
          {session.global && app.kind === "process" && (
            <Secrets env={env} app={app} session={session} />
          )}
          {session.global && app.supervision && (
            <Supervision
              session={session}
              environment={env.key}
              app={app.key}
              context={appContext}
              stopSignals={!!app.stopSignals}
              policy={app.supervision}
            />
          )}
          {session.global &&
            app.version &&
            app.kind === "process" &&
            app.desired && (
              <RuntimeEditor
                session={session}
                environment={env.key}
                app={app.key}
                context={appContext}
                path={app.desired.path}
              />
            )}
          {session.global && (!app.version || app.kind === "process") && (
            <Editor session={session} env={env} app={app} />
          )}
          <DeleteApplication session={session} env={env} app={app} />
        </div>
      )}
      {session.global && app.version && app.retainArtifacts && (
        <Retention env={env} app={app} session={session} />
      )}
      {session.global && <DisplayName env={env} app={app} session={session} />}
      {canControl && app.history && (
        <details>
          <summary>Deployment history</summary>
          {app.history.map((entry, i) => (
            <div key={entry.id} className="release">
              <strong>
                {entry.release?.version ?? "Local application"} · {entry.actor}
              </strong>
              <small>{entry.installed} UTC</small>
              <code>{entry.release?.sha256}</code>
              {(i > 0 || !session.global) && entry.release && (
                <DeploymentTrigger
                  kind={app.kind}
                  session={session}
                  env={env}
                  app={app.key}
                  context={`${entry.release.version} on ${appContext}`}
                  rollback={i > 0 ? entry.id : undefined}
                  release={entry.release}
                />
              )}
            </div>
          ))}
        </details>
      )}
      {app.kind === "process" && canControl && (
        <Logs env={env} app={app} session={session} />
      )}
    </article>
  );
}

export function Applications({
  application,
  session,
  env,
  back,
  viewChange,
}: Props & {
  application: string;
  back: () => void;
  viewChange: (view: string) => void;
}) {
  const appsQuery = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () =>
      api<{
        paused: boolean;
        reservedPorts?: string;
        route: Route;
        apps: App[];
        windows: WindowEntry[];
        missing?: { app: string; name: string }[];
        address: string;
        tls: {
          expires?: string;
          automatic: boolean;
          pending: number;
          expiring: boolean;
          reloadFailed: boolean;
        } | null;
      }>(endpoint(env)),
    refetchInterval: 10000,
  });
  const { data, dataUpdatedAt, error, refetch, isFetching, isPending } =
    appsQuery;
  const canBrowse = session.global || session.roles[env.key] === "admin";
  const canInspect = canBrowse || session.roles[env.key] === "operator";
  const focused = data?.apps.find((app) => app.key === application);
  const selectApp = (key: string) =>
    navigateRoute({ application: key, view: "" });
  if (application)
    return (
      <>
        <button className="back" onClick={() => selectApp("")}>
          <ArrowLeft size={16} />
          All apps in {env.name}
        </button>
        <div className="titlebar">
          <h1>{focused?.displayName || application}</h1>
          {data && focused && (
            <label className="launcher-switch">
              Switch app
              <select
                value={application}
                onChange={(e) => selectApp(e.target.value)}
              >
                {data.apps.map((app) => (
                  <option key={app.key} value={app.key}>
                    {app.displayName
                      ? app.displayName + " · " + app.key
                      : app.key}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
        <QueryState
          isPending={isPending}
          isFetching={isFetching}
          error={error}
          data={data}
          dataUpdatedAt={dataUpdatedAt}
          refetch={refetch}
          loadingLabel="Loading application…"
        >
          {(loaded) => {
            const app = loaded.apps.find((item) => item.key === application);
            if (!app) {
              return (
                <p role="alert">
                  This application is no longer available in {env.name}. Choose
                  another app from the environment.
                </p>
              );
            }
            return (
              <>
                <p className="hint">
                  Environment · {env.name} ({env.key})
                </p>
                {!canInspect && (
                  <p role="status">
                    <strong>View only in {env.name}</strong> · Ask an
                    administrator for operator access to control this
                    application.
                  </p>
                )}
                <Item
                  key={app.key}
                  app={app}
                  env={env}
                  session={session}
                  address={loaded.address}
                  secure={!!loaded.tls}
                  automatic={!!loaded.tls?.automatic}
                  paused={loaded.paused}
                  reservedPorts={loaded.reservedPorts}
                  focused
                />
                {(app.probe !== "process" ||
                  loaded.windows.some((w) => w.app === application)) && (
                  <Maintenance
                    key={"maintenance/" + application}
                    session={session}
                    environment={env.key}
                    onlyApp={application}
                    apps={[app]}
                    windows={loaded.windows.filter(
                      (w) => w.app === application,
                    )}
                  />
                )}
                {canBrowse && (
                  <button
                    className="back"
                    onClick={() =>
                      navigateRoute({
                        section: "SecOps",
                        sub: "rules",
                        scopeEnv: env.key,
                        scopeApp: application,
                      })
                    }
                  >
                    Security rules for this app
                  </button>
                )}
              </>
            );
          }}
        </QueryState>
      </>
    );
  return (
    <>
      <button className="back" onClick={back}>
        <ArrowLeft size={16} />
        All environments
      </button>
      <div className="titlebar">
        <h1>{env.name}</h1>
        <div className="flex flex-wrap gap-2">
          {session.global && data && (
            <RouteEditor session={session} env={env} route={data.route} />
          )}
          {canInspect && (
            <button onClick={() => viewChange("databases")}>Databases</button>
          )}
          {canBrowse && (
            <button onClick={() => viewChange("sources")}>
              Release sources
            </button>
          )}
          {session.global && !!data?.apps.length && (
            <Editor env={env} session={session} />
          )}
        </div>
      </div>
      <QueryState
        isPending={isPending}
        isFetching={isFetching}
        error={error}
        data={data}
        dataUpdatedAt={dataUpdatedAt}
        refetch={refetch}
        loadingLabel="Loading applications…"
      >
        {(loaded) => (
          <>
            <p>
              Applications {env.stableOnly ? "· Stable only" : ""} ·{" "}
              {loaded.address || "Application listener unavailable"}
            </p>
            <p className="hint">
              /{loaded.route.alias}/ {loaded.route.domain}{" "}
              {loaded.route.default ? "· Default environment" : ""}
            </p>
            {(loaded.apps.length > 0 || loaded.paused) && canInspect && (
              <EnvironmentControls
                session={session}
                env={env}
                paused={loaded.paused}
                retry={loaded.apps.some(
                  (app) => app.resumeRequested && !app.running,
                )}
                reloadCount={
                  loaded.apps.filter(
                    (a) =>
                      a.running &&
                      a.pending &&
                      !a.maintenance &&
                      !a.scheduled &&
                      !a.stopping &&
                      !a.version &&
                      (a.kind === "static" || a.parallel) &&
                      !(a.probe === "process" && a.observedState === "failed"),
                  ).length
                }
                runningApps={loaded.apps
                  .filter((app) => app.running)
                  .map((app) => app.displayName || app.key)}
              />
            )}
            {loaded.paused && (
              <p role="status">
                Environment stopped · Traffic, deployments and recovery paused
              </p>
            )}
            {loaded.tls && (
              <p
                role={
                  loaded.tls.expiring || loaded.tls.reloadFailed
                    ? "alert"
                    : "status"
                }
              >
                {loaded.tls.automatic && "ACME · "}
                {loaded.tls.expires && (
                  <>
                    Earliest observed certificate expiry ·{" "}
                    {new Date(loaded.tls.expires).toLocaleString()}.{" "}
                  </>
                )}
                {loaded.tls.pending > 0 && (
                  <>
                    Awaiting first TLS connection for {loaded.tls.pending}{" "}
                    hostnames.{" "}
                  </>
                )}
                {loaded.tls.reloadFailed
                  ? loaded.tls.automatic
                    ? "Certificate request failed. Check domain routing and the configured authority."
                    : "Reload failed. Check the certificate and key."
                  : loaded.tls.expiring
                    ? "Renew the certificate soon."
                    : ""}
              </p>
            )}
            {loaded.missing && loaded.missing.length > 0 && (
              <section className="site">
                <h2>Connection setup</h2>
                <p>
                  Complete the missing connections below before starting these
                  applications.
                </p>
                {loaded.missing.map((item) => (
                  <p key={item.app + "/" + item.name}>
                    {item.app === "@database"
                      ? "Configure database"
                      : item.app
                        ? item.app + " · assign secret"
                        : "Connect release source"}{" "}
                    <code>{item.name}</code>
                  </p>
                ))}
              </section>
            )}
            {(loaded.apps.some((a) => a.probe !== "process") ||
              loaded.windows.length > 0) && (
              <Maintenance
                environment={env.key}
                session={session}
                apps={loaded.apps.filter((a) => a.probe !== "process")}
                windows={loaded.windows}
              />
            )}
            {loaded.apps.length === 0 && (
              <div className="empty">
                <h2>No applications yet</h2>
                <p>
                  {session.global
                    ? "Add a local application to publish it under this environment."
                    : "Ask a global administrator to add an application."}
                </p>
                {session.global && <Editor env={env} session={session} />}
              </div>
            )}
            {loaded.apps.map((a) => (
              <Item
                key={a.key}
                app={a}
                env={env}
                session={session}
                address={loaded.address}
                secure={!!loaded.tls}
                automatic={!!loaded.tls?.automatic}
                paused={loaded.paused}
                reservedPorts={loaded.reservedPorts}
              />
            ))}
          </>
        )}
      </QueryState>
    </>
  );
}
