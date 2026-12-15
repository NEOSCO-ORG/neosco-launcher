import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Environment, type Session } from "./api";
import { Feedback } from "./shared";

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
  key: string;
  kind: string;
  running: boolean;
  parallel: boolean;
  desired?: {
    release?: Approval;
    args?: string[];
    path: string;
    workingDir?: string;
    parallel?: boolean;
    probe?: string;
    health?: string;
  };
};
export function Deployment({
  session,
  env,
  release,
  app,
  rollback,
  kind,
  compatibility,
  apply,
  available = [],
}: {
  session: Session;
  env: Environment;
  release: Approval;
  app?: string;
  rollback?: number;
  kind: string;
  compatibility?: Compatibility;
  apply?: boolean;
  available?: string[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, toggle] = useState(false);
  const [existing, select] = useState(app ?? "");
  const base = "environments/" + env.key;
  const targets = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () => api<{ apps: Target[] }>(base + "/apps"),
    enabled: open,
  });
  const processRelease = kind === "process";
  const target = targets.data?.apps.find((a) => a.key === existing);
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
  const deploy = useMutation({
    mutationFn: (form: FormData) =>
      api(
        base + "/deploy",
        {
          ...release,
          required: binding
            ? (binding.required ?? [])
            : form.getAll("required"),
          app: existing || form.get("app"),
          create: !existing && !processRelease,
          downtime: form.has("downtime"),
          useDefaults: form.getAll("useDefaults"),
          databaseReady: form.has("databaseReady"),
          schema: Number(form.get("schema")),
          rollback: rollback ?? 0,
          spa: form.has("spa"),
          api: form.get("api") ?? "",
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["apps", env.key] });
    },
  });
  const action = apply
    ? "Apply changes"
    : rollback
      ? "Roll back"
      : app
        ? "Redeploy release"
        : "Review deployment";
  return (
    <>
      <button
        disabled={deploy.isPending}
        onClick={() => {
          deploy.reset();
          inspect.reset();
          toggle(true);
          select(app ?? "");
          dialog.current?.showModal();
        }}
      >
        {action}
      </button>
      {deploy.isSuccess && (
        <span role="status">Deployed {release.version}</span>
      )}
      <dialog
        ref={dialog}
        aria-label={action}
        onClose={() => {
          toggle(false);
          dialog.current?.querySelector("form")?.reset();
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            deploy.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>{action}</h2>
            <button
              type="button"
              aria-label="Close"
              onClick={() => dialog.current?.close()}
            >
              <X size={16} />
            </button>
          </div>
          <p>
            {env.name} · {release.component} {release.variant} ·{" "}
            {release.version}
          </p>
          <div className="release">
            <strong>
              {release.source} / {release.repository} / {release.channel}
            </strong>
            <code>Commit {release.commit}</code>
            <code>SHA-256 {release.sha256}</code>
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
                      {a.key}
                    </option>
                  ))}
              </select>
            </label>
          ) : (
            <p>Application · {app}</p>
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
                  Optional. A missing grant, version or checksum match will
                  block deployment.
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
                        disabled={inspect.isPending || deploy.isPending}
                        onClick={(event) => {
                          const form = event.currentTarget.form;
                          if (form) inspect.mutate(new FormData(form));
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
                            Unchecked settings keep the current values. Verify
                            the program and arguments before deploying.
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
                          {defaults.port && (
                            <p>Port · assigned by the launcher</p>
                          )}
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
                        <p>
                          Supported versions · {compatibility.minimumSchema} to{" "}
                          {compatibility.maximumSchema}
                        </p>
                      ) : (
                        <p>Leave blank for standalone releases.</p>
                      )}
                      <label className="toggle">
                        <input
                          type="checkbox"
                          name="databaseReady"
                          required={!!compatibility}
                        />
                        I verified the connection and schema for this
                        environment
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
                Only deploy trusted code. It runs as the launcher user with
                assigned secrets. The launcher does not inspect the database.
              </p>
            </fieldset>
          ) : !existing ? (
            <>
              <label>
                Application key
                <input name="app" required placeholder="site" maxLength={40} />
              </label>
              <label>
                Public API URL (optional)
                <input name="api" />
              </label>
              <label className="toggle">
                <input type="checkbox" name="spa" />
                Serve index.html for deep links
              </label>
            </>
          ) : (
            <p>This switches the selected site after verification.</p>
          )}
          {!processRelease && (
            <p className="hint">
              Only deploy trusted standalone sites. This action publishes the
              selected files and leaves databases unchanged.
            </p>
          )}
          <Feedback error={deploy.error ?? targets.error} />
          <button
            className="primary"
            disabled={
              deploy.isPending ||
              inspect.isPending ||
              (processRelease && !target)
            }
          >
            {deploy.isPending
              ? "Verifying package…"
              : rollback
                ? "Confirm rollback"
                : processRelease
                  ? "Deploy process"
                  : "Deploy site"}
          </button>
        </form>
      </dialog>
    </>
  );
}
