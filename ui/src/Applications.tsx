import { Sources } from "./Sources";
import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink, Plus, X } from "lucide-react";
import { api, queries, type Environment, type Session } from "./api";
import { Feedback } from "./shared";

type Config = {
  args?: string[];
  health?: string;
  kind: string;
  path: string;
  api?: string;
  spa?: boolean;
};
type App = {
  key: string;
  prefix: string;
  kind: string;
  running: boolean;
  maintenance: boolean;
  healthy: boolean;
  pending: boolean;
  desired?: Config;
};
type Props = { session: Session; env: Environment };
const endpoint = (env: Environment) => "environments/" + env.key + "/apps";
const refresh = (env: Environment) =>
  queries.invalidateQueries({ queryKey: ["apps", env.key] });
function Editor({ session, env, app }: Props & { app?: App }) {
  const [kind, setKind] = useState(app?.kind ?? "static");
  const dialog = useRef<HTMLDialogElement>(null);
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
                  health: form.get("health"),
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
      await refresh(env);
    },
  });
  return (
    <>
      <button
        className={app ? "" : "primary"}
        onClick={() => {
          setKind(app?.kind ?? "static");
          save.reset();
          dialog.current?.showModal();
        }}
      >
        {app ? (
          "Settings"
        ) : (
          <>
            <Plus size={17} />
            New application
          </>
        )}
      </button>
      <dialog
        ref={dialog}
        aria-label="Application settings"
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>{app ? app.key : "New application"}</h2>
            <button
              aria-label="Close"
              type="button"
              onClick={() => dialog.current?.close()}
            >
              <X size={18} />
            </button>
          </div>
          {!app && (
            <label>
              Application key
              <input
                name="key"
                required
                maxLength={40}
                pattern="[a-z][a-z0-9\-]*"
                placeholder="site"
              />
            </label>
          )}
          {!app && (
            <label>
              Application type
              <select value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="static">Static site</option>
                <option value="process">HTTP process</option>
              </select>
            </label>
          )}
          {kind === "process" ? (
            <>
              <label>
                Executable
                <input
                  required
                  name="path"
                  defaultValue={app?.desired?.path}
                  placeholder="Absolute path to a trusted executable"
                />
              </label>
              <label>
                Arguments (one per line)
                <textarea
                  rows={3}
                  name="args"
                  defaultValue={app?.desired?.args?.join("\n")}
                />
              </label>
              <p className="hint">
                Runs as the launcher user. Use HOST and PORT or pass {"{port}"}{" "}
                in an argument. Do not include secrets.
              </p>
              <label>
                Health path
                <input
                  required
                  name="health"
                  defaultValue={app?.desired?.health ?? "/"}
                />
              </label>
            </>
          ) : (
            <>
              {" "}
              <label>
                Site directory
                <input
                  required
                  name="path"
                  defaultValue={app?.desired?.path}
                  placeholder="Absolute path to the built site"
                />
              </label>
              <p className="hint">
                Choose a directory containing only public files and an
                index.html.
              </p>
              <label>
                Public API URL (optional)
                <input
                  name="api"
                  defaultValue={app?.desired?.api}
                  placeholder="/example/api/"
                />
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
            {app?.running
              ? kind === "process"
                ? "Stop and start to apply these changes."
                : "Changes take effect on reload."
              : "This application stays stopped until you start it."}
          </p>
          <Feedback error={save.error} />
          <button className="primary" disabled={save.isPending}>
            {app ? "Save settings" : "Create application"}
          </button>
        </form>
      </dialog>
    </>
  );
}

function Logs({ env, app }: { env: Environment; app: App }) {
  const [open, toggle] = useState(false);
  const { data, error } = useQuery({
    queryKey: ["logs", env.key, app.key],
    queryFn: () =>
      api<{ text: string }>(endpoint(env) + "/" + app.key + "/logs"),
    enabled: open,
    refetchInterval: open ? 3000 : false,
    gcTime: 0,
  });
  return (
    <div>
      <button aria-expanded={open} onClick={() => toggle(!open)}>
        {open ? "Hide logs" : "View logs"}
      </button>
      {open && (
        <>
          <p className="hint">Latest 64 KiB of standard output and errors</p>
          <Feedback error={error} />
          <pre className="output">{data?.text || "No output yet"}</pre>
        </>
      )}
    </div>
  );
}
function Item({
  app,
  env,
  session,
  address,
}: Props & { app: App; address: string }) {
  const actions = useMutation({
    mutationFn: (action: string) =>
      api(endpoint(env) + "/" + app.key + "/" + action, {}, session.csrf),
    onSuccess: () => refresh(env),
  });
  const change = (action: string, title: string) => (
    <button
      disabled={actions.isPending || (!address && action === "start")}
      onClick={() => actions.mutate(action)}
    >
      {title}
    </button>
  );
  const canControl =
    session.global ||
    ["operator", "admin"].includes(session.roles[env.key] ?? "");
  return (
    <article className="site">
      <div className="titlebar">
        <h2>{app.key}</h2>
        <strong className={app.healthy && !app.maintenance ? "healthy" : ""}>
          {!app.running
            ? "Stopped"
            : app.maintenance
              ? "Maintenance"
              : app.healthy
                ? "Healthy"
                : "Unavailable"}
        </strong>
      </div>
      <div className="flex gap-2 items-center">
        <code>{app.prefix}</code>
        {app.running && address && (
          <a
            href={"http://" + address + app.prefix}
            target="_blank"
            rel="noreferrer"
          >
            {app.kind === "static" ? "Open site" : "Open application"}{" "}
            <ExternalLink size={14} />
          </a>
        )}
      </div>
      {app.pending && (
        <p>{app.kind === "process" ? "Pending restart" : "Pending reload"}</p>
      )}
      <div className="flex gap-2 flex-wrap">
        {canControl &&
          (app.running ? (
            <>
              {app.kind === "static" &&
                app.pending &&
                change("reload", "Reload")}
              {app.maintenance
                ? change("resume", "Resume")
                : change("hold", "Maintenance")}
              {change("stop", "Stop")}
            </>
          ) : (
            change("start", "Start")
          ))}
        {session.global && <Editor session={session} env={env} app={app} />}
      </div>
      <Feedback error={actions.error} />
      {app.kind === "process" && canControl && <Logs env={env} app={app} />}
    </article>
  );
}

export function Applications({
  session,
  env,
  back,
}: Props & { back: () => void }) {
  const [sources, browse] = useState(false);
  const { data, error } = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () => api<{ apps: App[]; address: string }>(endpoint(env)),
    refetchInterval: 10000,
  });
  const canBrowse = session.global || session.roles[env.key] === "admin";
  if (sources && canBrowse)
    return <Sources session={session} env={env} back={() => browse(false)} />;
  return (
    <>
      <button className="back" onClick={back}>
        <ArrowLeft size={16} />
        All environments
      </button>
      <div className="titlebar">
        <h1>{env.name}</h1>
        <div className="flex flex-wrap gap-2">
          {canBrowse && (
            <button onClick={() => browse(true)}>Release sources</button>
          )}
          {session.global && <Editor env={env} session={session} />}
        </div>
      </div>
      <p>
        Applications · {data?.address || "Application listener unavailable"}
      </p>
      <Feedback error={error} />
      {data?.apps.length === 0 && (
        <div className="empty">
          <h2>No applications yet</h2>
          <p>
            {session.global
              ? "Add a local application to publish it under this environment."
              : "Ask a global administrator to add an application."}
          </p>
        </div>
      )}
      {data?.apps.map((a) => (
        <Item
          key={a.key}
          app={a}
          env={env}
          session={session}
          address={data.address}
        />
      ))}
    </>
  );
}
