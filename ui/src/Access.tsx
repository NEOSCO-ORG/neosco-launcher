import { UsernameField } from "./FormFields";
import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { UserRound, Plus, X } from "lucide-react";
import { api, queries, type Session, type Environment } from "./api";
import { useLauncherContext } from "./LauncherContext";
import { ModalDialog } from "./ModalDialog";
import {
  ConfirmDialog,
  Feedback,
  FilteredEmptyState,
  LiveUpdateControl,
  QueryState,
  RowActionButton,
  StatusRegion,
  TargetNodeBadge,
  usePolledQuery,
} from "./shared";

type User = Pick<Session, "username" | "global" | "roles"> & {
  disabled: boolean;
};
type Props = { session: Session; environments: Environment[] };

function UserEditor({ session, environments, user }: Props & { user?: User }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [global, setGlobal] = useState(false);
  const globalHintId = useId();
  const rolesHintId = useId();
  const disableHintId = useId();
  const save = useMutation({
    mutationFn: (data: FormData) => {
      const roles: Record<string, string> = {};
      if (!global)
        for (const env of environments) {
          const role = data.get("env-" + env.key);
          if (role) roles[env.key] = String(role);
        }
      return api(
        "users",
        {
          username: user?.username ?? data.get("username"),
          create: !user,
          password: data.get("password"),
          disabled: data.has("disabled"),
          global,
          roles,
        },
        session.csrf,
      );
    },
    onSuccess: async () => {
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["users"] });
    },
  });
  const [openKey, setOpenKey] = useState(0);
  return (
    <>
      {user ? (
        <RowActionButton
          context={user.username}
          onClick={() => {
            setGlobal(user.global);
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Manage
        </RowActionButton>
      ) : (
        <button
          className="primary"
          onClick={() => {
            setGlobal(false);
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          <Plus size={17} />
          New user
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
                <h2 id={titleId}>{user ? user.username : "New user"}</h2>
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
            {!user && (
              <label>
                Username
                <UsernameField name="username" autoComplete="off" />
              </label>
            )}
            <label>
              {user ? "Reset password (optional)" : "Password"}
              <input
                name="password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                required={!user}
                placeholder="At least 12 characters"
              />
            </label>
            <label className="toggle">
              <input
                type="checkbox"
                checked={global}
                aria-describedby={global ? globalHintId : undefined}
                onChange={(e) => setGlobal(e.target.checked)}
              />
              Global administrator
            </label>
            {!global && (
              <p className="hint" id={rolesHintId}>
                Viewers can check status. Operators can also start and stop
                applications. Admins can change environment settings and access
                rules.
              </p>
            )}
            {global && (
              <p className="hint" id={globalHintId}>
                Full control of this launcher and all environments.
              </p>
            )}
            <fieldset
              className="role-list"
              hidden={global}
              aria-describedby={!global ? rolesHintId : undefined}
            >
              <legend>Environment roles</legend>
              {environments.map((e) => (
                <label key={e.key}>
                  {e.name}
                  <select
                    name={"env-" + e.key}
                    defaultValue={user?.roles[e.key] ?? ""}
                  >
                    <option value="">No access</option>
                    <option value="viewer">Viewer</option>
                    <option value="operator">Operator</option>
                    <option value="admin">Admin</option>
                  </select>
                </label>
              ))}
            </fieldset>
            {user && (
              <>
                <label className="toggle">
                  <input
                    type="checkbox"
                    name="disabled"
                    defaultChecked={user.disabled}
                    aria-describedby={disableHintId}
                  />
                  Disable this account
                </label>
                <p className="hint" id={disableHintId}>
                  Saving signs this user out of all sessions.
                </p>
              </>
            )}
            <Feedback error={save.error} />
            <button className="primary" disabled={save.isPending}>
              {user ? "Save access" : "Create user"}
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}

export function Access(props: Props) {
  const launcher = useLauncherContext();
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api<User[]>("users"),
  });
  return (
    <>
      <div className="titlebar">
        <h1>Users</h1>
        <UserEditor {...props} />
      </div>
      <p>Assign access to individual environments or the whole launcher.</p>
      <QueryState
        isPending={users.isPending}
        isFetching={users.isFetching}
        error={users.error}
        data={users.data}
        dataUpdatedAt={users.dataUpdatedAt}
        refetch={users.refetch}
        loadingLabel="Loading users…"
        empty={<p>No users configured.</p>}
      >
        {(data) => (
          <div className="rows">
            {data.map((u) => (
              <div className="env" key={u.username}>
                <UserRound size={18} />
                <div>
                  <h2 className="row-title">{u.username}</h2>
                  <small>
                    {u.disabled
                      ? "Disabled"
                      : u.global
                        ? "Global administrator"
                        : Object.entries(u.roles)
                            .map(([k, v]) => k + " · " + v)
                            .join(", ") || "No access"}
                  </small>
                </div>
                <div className="ml-auto">
                  {!launcher.isRemote &&
                  u.username === props.session.username ? (
                    "You"
                  ) : (
                    <UserEditor {...props} user={u} />
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </QueryState>
    </>
  );
}

type Event = {
  time: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  source?: string;
};
type AuditPolicy = { days: number; mode: "keep" | "archive" | "prune" };
function AuditRetention({
  session,
  policy,
}: {
  session: Session;
  policy: AuditPolicy;
}) {
  const [mode, setMode] = useState<AuditPolicy["mode"]>(policy.mode);
  const [pendingPolicy, setPendingPolicy] = useState<AuditPolicy | null>(null);
  useEffect(() => {
    setMode(policy.mode);
    setPendingPolicy(null);
  }, [policy.days, policy.mode]);
  const save = useMutation({
    mutationFn: (body: AuditPolicy & { confirm: boolean }) =>
      api("audit/retention", body, session.csrf),
    onSuccess: async () => {
      setPendingPolicy(null);
      await Promise.all([
        queries.invalidateQueries({ queryKey: ["audit-retention"] }),
        queries.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Audit retention</h2>
        <strong>
          {policy.days} days · {policy.mode}
        </strong>
      </div>
      <p>
        Expired events are processed at startup and every minute. Removal never
        runs before the configured window has elapsed.
      </p>
      <form
        key={`${policy.days}-${policy.mode}`}
        onChange={() => save.reset()}
        onSubmit={(e) => {
          e.preventDefault();
          const data = new FormData(e.currentTarget);
          const next: AuditPolicy = {
            days: Number(data.get("days")),
            mode,
          };
          if (next.mode !== "keep") {
            save.reset();
            setPendingPolicy(next);
            return;
          }
          save.mutate({ ...next, confirm: false });
        }}
      >
        <label>
          Retention days
          <input
            type="number"
            name="days"
            min={1}
            max={3650}
            required
            defaultValue={policy.days}
          />
        </label>
        <label>
          Expired-event handling
          <select
            name="mode"
            value={mode}
            onChange={(e) => setMode(e.target.value as AuditPolicy["mode"])}
          >
            <option value="keep">Keep all events (no automatic removal)</option>
            <option value="archive">
              Export to a private JSONL archive, then remove
            </option>
            <option value="prune">Remove expired events</option>
          </select>
        </label>
        <p className="hint">
          Archives stay in the launcher data directory outside state backups.
          Copy them separately if you need to retain them.
        </p>
        <Feedback error={pendingPolicy !== null ? null : save.error} />
        <button disabled={save.isPending}>Save audit retention</button>
        <StatusRegion as="small">
          {save.isSuccess ? "Retention policy saved" : null}
        </StatusRegion>
      </form>
      <ConfirmDialog
        open={pendingPolicy !== null}
        title={
          pendingPolicy?.mode === "archive"
            ? "Archive and remove expired audit events?"
            : "Remove expired audit events?"
        }
        targetContext={
          pendingPolicy && (
            <p className="hint">
              Audit retention:{" "}
              <strong>
                {policy.days} days · {policy.mode}
              </strong>{" "}
              →{" "}
              <strong>
                {pendingPolicy.days} days · {pendingPolicy.mode}
              </strong>
            </p>
          )
        }
        impact={
          pendingPolicy && (
            <p>
              {pendingPolicy.mode === "archive" ? (
                <>
                  Starting on the next minute tick, audit events older than{" "}
                  <strong>{pendingPolicy.days} days</strong> will be exported to
                  a private JSONL archive and permanently deleted from the audit
                  database. Archives stay in the launcher data directory outside
                  state backups.
                </>
              ) : (
                <>
                  Starting on the next minute tick, audit events older than{" "}
                  <strong>{pendingPolicy.days} days</strong> will be permanently
                  deleted from the audit database without archiving. This action
                  cannot be undone.
                </>
              )}
            </p>
          )
        }
        checkboxLabel="I understand that expired events will be archived or removed"
        confirmLabel={
          pendingPolicy?.mode === "archive"
            ? "Save and archive events"
            : "Save and remove events"
        }
        isPending={save.isPending}
        error={save.error}
        onClose={() => {
          save.reset();
          setPendingPolicy(null);
        }}
        onConfirm={() => {
          if (pendingPolicy !== null) {
            save.mutate({ ...pendingPolicy, confirm: true });
          }
        }}
      />
    </section>
  );
}
const auditTitles: Record<string, string> = {
  "user.create": "User created",
  "user.update": "User updated",
  "audit.retention": "Retention changed",
  "status.configure": "Public status settings saved",
  login: "Sign-in",
  logout: "Sign-out",
};
function auditTitle(action: string) {
  const words = action.replace(/[._-]+/g, " ");
  return auditTitles[action] ?? words.charAt(0).toUpperCase() + words.slice(1);
}
export function Audit({ session }: { session: Session }) {
  const [text, filter] = useState("");
  const [debouncedText, setDebouncedText] = useState("");
  const [failed, failures] = useState(false);
  const [interacted, setInteracted] = useState(false);
  useEffect(() => {
    if (text === debouncedText) return;
    const timer = setTimeout(() => {
      setDebouncedText(text);
      setInteracted(true);
    }, 300);
    return () => clearTimeout(timer);
  }, [text, debouncedText]);
  const audit = usePolledQuery({
    queryKey: ["audit"],
    queryFn: () => api<Event[]>("audit"),
    intervalMs: 15000,
  });
  const retention = useQuery({
    queryKey: ["audit-retention"],
    queryFn: () => api<AuditPolicy>("audit/retention"),
  });
  const matchEvents = (items: Event[] | undefined, query: string) =>
    items?.filter(
      (e) =>
        (!failed || e.outcome !== "success") &&
        [e.action, auditTitle(e.action), e.actor, e.target, e.outcome, e.source]
          .join(" ")
          .toLowerCase()
          .includes(query.trim().toLowerCase()),
    );
  const clearFilters = () => {
    filter("");
    setDebouncedText("");
    failures(false);
    setInteracted(true);
  };
  const announcedEvents = matchEvents(audit.data, debouncedText);
  const statusSummary =
    interacted && announcedEvents
      ? announcedEvents.length === 0
        ? "No matching audit activity."
        : `${announcedEvents.length} matching audit ${announcedEvents.length === 1 ? "event" : "events"}.`
      : "";
  return (
    <>
      <h1>Audit log</h1>
      <LiveUpdateControl {...audit.liveControlProps} />
      <p>Latest 200 events · newest first · UTC</p>
      <div className="actions">
        <label>
          Search activity
          <input
            type="search"
            placeholder="Action, user or target"
            value={text}
            onChange={(e) => filter(e.target.value)}
          />
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            checked={failed}
            onChange={(e) => {
              failures(e.target.checked);
              setDebouncedText(text);
              setInteracted(true);
            }}
          />
          Failures only
        </label>
      </div>
      <StatusRegion visuallyHidden>{statusSummary}</StatusRegion>
      <QueryState
        isPending={audit.isPending}
        isFetching={audit.isFetching}
        error={audit.error}
        data={audit.data}
        dataUpdatedAt={audit.dataUpdatedAt}
        refetch={audit.refetch}
        loadingLabel="Loading audit log…"
      >
        {(data) => {
          const events = data.filter(
            (e) =>
              (!failed || e.outcome !== "success") &&
              [
                e.action,
                auditTitle(e.action),
                e.actor,
                e.target,
                e.outcome,
                e.source,
              ]
                .join(" ")
                .toLowerCase()
                .includes(text.trim().toLowerCase()),
          );
          if (events.length === 0) {
            return (
              <FilteredEmptyState
                totalCount={data.length}
                hasActiveFilter={text.trim() !== "" || failed}
                emptyMessage="No audit activity recorded yet."
                filteredMessage="No audit events match the active filters."
                clearLabel="Clear filters"
                onClear={clearFilters}
              />
            );
          }
          return (
            <div className="rows">
              {events.map((e, i) => (
                <div className="env" key={i}>
                  <div>
                    <strong>{auditTitle(e.action)}</strong>
                    <p>{e.target || "Launcher"}</p>
                    <small>{e.action}</small>
                  </div>
                  <div>
                    {e.actor} {e.source && <small>from {e.source}</small>}
                  </div>
                  <span className={e.outcome === "success" ? "" : "error"}>
                    {e.outcome}
                  </span>
                  <time>{e.time}</time>
                </div>
              ))}
            </div>
          );
        }}
      </QueryState>
      <details>
        <summary>Audit retention settings</summary>
        <QueryState
          isPending={retention.isPending}
          isFetching={retention.isFetching}
          error={retention.error}
          data={retention.data}
          dataUpdatedAt={retention.dataUpdatedAt}
          refetch={retention.refetch}
          loadingLabel="Loading audit retention…"
        >
          {(policy) => <AuditRetention session={session} policy={policy} />}
        </QueryState>
      </details>
    </>
  );
}
