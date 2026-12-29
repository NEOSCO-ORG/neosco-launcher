import { navigateRoute, useLauncherRoute } from "./navigation";
import { VariableName } from "./FormFields";
import { useRef, useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session, type Environment } from "./api";
import {
  Feedback,
  QueryState,
  RowActionButton,
  TargetNodeBadge,
} from "./shared";
import { ConfirmDialog } from "./ConfirmDialog";
import { ModalDialog } from "./ModalDialog";

type Shared = {
  name: string;
  file: boolean;
  revision?: string;
  environments?: string[];
  consumers: string[];
};
type Props = { session: Session; environments: Environment[] };
async function refresh() {
  await Promise.all(
    ["shared", "apps"].map((key) =>
      queries.invalidateQueries({ queryKey: [key] }),
    ),
  );
}

function Editor({ session, environments, item }: Props & { item?: Shared }) {
  const { scopeEnv } = useLauncherRoute();
  const dialog = useRef<HTMLDialogElement>(null);
  const [clear, remove] = useState(false);
  const save = useMutation({
    gcTime: 0,
    mutationFn: (f: FormData) =>
      api(
        "shared-secrets",
        {
          name: item?.name ?? f.get("name"),
          revision: item?.revision,
          clear,
          file: f.has("file"),
          value: clear ? "" : f.get("value"),
          environments: clear ? [] : f.getAll("env"),
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await refresh();
    },
    onError: () => queries.invalidateQueries({ queryKey: ["shared"] }),
  });
  const [openKey, setOpenKey] = useState(0);
  return (
    <>
      {item ? (
        <RowActionButton
          context={item.name}
          onClick={() => {
            remove(false);
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Manage
        </RowActionButton>
      ) : (
        <button
          type="button"
          className="primary"
          onClick={() => {
            remove(false);
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          New shared secret
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        preventCancel={save.isPending}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        {({ titleId }) => (
          <form
            key={openKey}
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>{item?.name ?? "New shared secret"}</h2>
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
            {!item && (
              <label>
                Variable name
                <VariableName name="name" placeholder="APP_TOKEN" />
              </label>
            )}
            {!clear && (
              <>
                <label>
                  {item ? "Replacement value" : "Secret value"}
                  <input
                    type="password"
                    autoComplete="new-password"
                    name="value"
                    required={!item}
                    placeholder={
                      item ? "Leave blank to keep the current value" : ""
                    }
                  />
                </label>
                <label className="toggle">
                  <input
                    type="checkbox"
                    name="file"
                    defaultChecked={item?.file}
                  />
                  Pass a protected file path in this variable
                </label>
                <fieldset>
                  <legend>Delegate to environments</legend>
                  {environments.length === 0 && (
                    <p>No environments available.</p>
                  )}
                  {environments.map((env) => (
                    <label key={env.key} className="toggle">
                      <input
                        name="env"
                        type="checkbox"
                        value={env.key}
                        defaultChecked={
                          item
                            ? item.environments?.includes(env.key)
                            : scopeEnv === env.key
                        }
                      />
                      {env.name}
                    </label>
                  ))}
                </fieldset>
              </>
            )}
            {item && (
              <>
                <p>Current consumers · {item.consumers.join(", ") || "None"}</p>
                <p className="hint">
                  Removing an environment revokes all its grants. Running
                  processes keep their current values until reloaded or
                  restarted.
                </p>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={clear}
                    onChange={(e) => remove(e.target.checked)}
                  />
                  Delete this secret and revoke all grants
                </label>
              </>
            )}
            <Feedback error={save.error} />
            <button
              className={clear ? "danger-action" : "primary"}
              disabled={save.isPending}
            >
              {clear ? "Confirm deletion" : "Save shared secret"}
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}

function EligibleProcesses({
  env,
  session,
}: {
  env: Environment;
  session: Session;
}) {
  const [open, setOpen] = useState(false);
  const apps = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () =>
      api<{ apps: { key: string; kind: string; displayName?: string }[] }>(
        "environments/" + env.key + "/apps",
      ),
    enabled: open,
    select: (data) => data.apps.filter((a) => a.kind === "process"),
  });
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Grant to a process in {env.name}</summary>
      {open && (
        <QueryState
          isPending={apps.isPending}
          isFetching={apps.isFetching}
          error={apps.error}
          data={apps.data}
          dataUpdatedAt={apps.dataUpdatedAt}
          refetch={apps.refetch}
          empty={<p>No processes in this environment.</p>}
        >
          {(rows) => (
            <div className="actions">
              {rows.map((a) => (
                <button
                  key={a.key}
                  onClick={() =>
                    navigateRoute({
                      section: "Environments",
                      environment: env.key,
                      application: a.key,
                      view: "",
                    })
                  }
                >
                  {a.displayName || a.key} · {env.key}/{a.key}
                </button>
              ))}
            </div>
          )}
        </QueryState>
      )}
    </details>
  );
}
export function SharedSecrets(props: Props) {
  const { scopeEnv, scopeApp } = useLauncherRoute();
  const source = props.environments.find((e) => e.key === scopeEnv);
  const shared = useQuery({
    queryKey: ["shared", "global", props.session.username],
    queryFn: () => api<Shared[]>("shared-secrets"),
  });
  return (
    <>
      <div className="titlebar">
        <h1>Shared secrets</h1>
        <Editor {...props} />
      </div>
      {source && scopeApp && (
        <p>
          <button
            onClick={() =>
              navigateRoute({
                section: "Environments",
                environment: scopeEnv,
                application: scopeApp,
                view: "",
              })
            }
          >
            Back to {source.name} / {scopeApp}
          </button>{" "}
          New secrets will initially select {source.name}.
        </p>
      )}
      <p>
        Choose which environments can use a variable. An administrator must then
        grant it to each process.
      </p>
      <QueryState
        isPending={shared.isPending}
        isFetching={shared.isFetching}
        error={shared.error}
        data={shared.data}
        dataUpdatedAt={shared.dataUpdatedAt}
        refetch={shared.refetch}
        loadingLabel="Loading shared secrets…"
        empty={
          <div className="empty">
            <h2>No shared secrets</h2>
          </div>
        }
      >
        {(items) =>
          items.map((item) => (
            <article key={item.name}>
              <div className="titlebar">
                <h2>{item.name}</h2>
                <Editor key={item.name} item={item} {...props} />
              </div>
              <p>Environments · {item.environments?.join(", ") || "None"}</p>
              <p>Consumers · {item.consumers.join(", ") || "None"}</p>
              {!item.consumers.length && (
                <div className="actions">
                  <small>
                    {item.environments?.length
                      ? "Open a process and choose Shared grants to grant access."
                      : "Edit this secret to select an environment first."}
                  </small>
                  {props.environments
                    .filter((e) => item.environments?.includes(e.key))
                    .map((e) => (
                      <EligibleProcesses
                        key={e.key}
                        env={e}
                        session={props.session}
                      />
                    ))}
                </div>
              )}
            </article>
          ))
        }
      </QueryState>
    </>
  );
}

export function Grants({
  session,
  env,
  app,
  context,
}: {
  session: Session;
  env: Environment;
  app: string;
  context?: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const grantsHeading = useRef<HTMLHeadingElement>(null);
  const [open, toggle] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const base = "environments/" + env.key;
  const grants = useQuery({
    queryKey: ["shared", "env", env.key, session.username],
    queryFn: () => api<Shared[]>(base + "/shared-secrets"),
    enabled: open,
  });
  const save = useMutation({
    mutationFn: ({ name, clear }: { name: string; clear: boolean }) =>
      api(
        base + "/apps/" + app + "/shared-secrets",
        { name, clear },
        session.csrf,
      ),
    onSuccess: refresh,
  });
  return (
    <>
      <RowActionButton
        context={context ?? app}
        onClick={() => {
          save.reset();
          toggle(true);
          dialog.current?.showModal();
        }}
      >
        Shared grants
      </RowActionButton>
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={save.isPending}
        onClose={() => {
          setRevokeTarget(null);
          toggle(false);
        }}
      >
        {({ titleId, descriptionId }) => (
          <>
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId} ref={grantsHeading} tabIndex={-1}>
                  {env.key} / {app}
                </h2>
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
              Grant only the variables this process needs. Changes apply on
              reload or restart.
            </p>
            <Feedback error={revokeTarget ? null : save.error} />
            {open && (
              <QueryState
                isPending={grants.isPending}
                isFetching={grants.isFetching}
                error={grants.error}
                data={grants.data}
                dataUpdatedAt={grants.dataUpdatedAt}
                refetch={grants.refetch}
                loadingLabel="Loading shared secrets…"
                empty={
                  <>
                    <p>No shared secrets delegated to this environment.</p>
                    {session.global ? (
                      <button
                        onClick={() =>
                          navigateRoute({
                            section: "Shared secrets",
                            scopeEnv: env.key,
                            scopeApp: app,
                          })
                        }
                      >
                        Manage shared secrets for {env.name}
                      </button>
                    ) : (
                      <p>
                        Ask a global administrator to share a secret with{" "}
                        {env.name} first.
                      </p>
                    )}
                  </>
                }
              >
                {(items) =>
                  items.map((item) => {
                    const clear = item.consumers.includes(app);
                    return (
                      <div className="titlebar" key={item.name}>
                        <code>
                          {item.name}
                          {item.file ? " · file path" : ""}
                        </code>
                        <button
                          type="button"
                          disabled={grants.isFetching || save.isPending}
                          onClick={() => {
                            if (clear) {
                              save.reset();
                              setRevokeTarget(item.name);
                            } else {
                              save.mutate({ name: item.name, clear: false });
                            }
                          }}
                        >
                          {clear ? "Revoke" : "Grant"} {item.name}
                        </button>
                      </div>
                    );
                  })
                }
              </QueryState>
            )}
          </>
        )}
      </ModalDialog>
      <ConfirmDialog
        open={!!revokeTarget}
        title={`Revoke ${revokeTarget ?? ""}?`}
        fallbackFocusRef={grantsHeading}
        impact={
          <p>
            Remove shared secret <code>{revokeTarget}</code> from{" "}
            <strong>
              {env.key}/{app}
            </strong>
            . Running processes keep their current value until reloaded or
            restarted.
          </p>
        }
        confirmLabel={revokeTarget ? `Revoke ${revokeTarget}` : "Revoke"}
        isPending={save.isPending}
        error={save.error}
        onClose={() => {
          save.reset();
          setRevokeTarget(null);
        }}
        onConfirm={() => {
          if (revokeTarget) {
            save.mutate(
              { name: revokeTarget, clear: true },
              { onSuccess: () => setRevokeTarget(null) },
            );
          }
        }}
      />
    </>
  );
}
