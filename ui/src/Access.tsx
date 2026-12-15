import { UsernameField } from "./FormFields";
import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { UserRound, Plus, X } from "lucide-react";
import { api, queries, type Session, type Environment } from "./api";
import { Feedback } from "./shared";

type User = Pick<Session, "username" | "global" | "roles"> & {
  disabled: boolean;
};
type Props = { session: Session; environments: Environment[] };

function UserEditor({ session, environments, user }: Props & { user?: User }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [global, setGlobal] = useState(false);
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
  return (
    <>
      <button
        className={user ? "" : "primary"}
        onClick={() => {
          setGlobal(user?.global ?? false);
          save.reset();
          dialog.current?.showModal();
        }}
      >
        {user ? (
          "Manage"
        ) : (
          <>
            <Plus size={17} />
            New user
          </>
        )}
      </button>
      <dialog
        ref={dialog}
        aria-label={user ? "Manage user" : "New user"}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>{user ? user.username : "New user"}</h2>
            <button
              aria-label="Close"
              type="button"
              onClick={() => dialog.current?.close()}
            >
              <X size={18} />
            </button>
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
              onChange={(e) => setGlobal(e.target.checked)}
            />
            Global administrator
          </label>
          {!global && (
            <p className="hint">
              Viewers can check status. Operators can also start and stop
              applications. Admins can change environment settings and access
              rules.
            </p>
          )}
          {global && (
            <p className="hint">
              Full control of this launcher and all environments.
            </p>
          )}
          <div className="role-list" hidden={global}>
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
          </div>
          {user && (
            <>
              <label className="toggle">
                <input
                  type="checkbox"
                  name="disabled"
                  defaultChecked={user.disabled}
                />
                Disable this account
              </label>
              <p className="hint">
                Saving signs this user out of all sessions.
              </p>
            </>
          )}
          <Feedback error={save.error} />
          <button className="primary" disabled={save.isPending}>
            {user ? "Save access" : "Create user"}
          </button>
        </form>
      </dialog>
    </>
  );
}

export function Access(props: Props) {
  const { data, error } = useQuery({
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
      <Feedback error={error} />
      {data && (
        <div className="rows">
          {data.map((u) => (
            <div className="env" key={u.username}>
              <UserRound size={18} />
              <div>
                <h3>{u.username}</h3>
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
                {u.username === props.session.username ? (
                  "You"
                ) : (
                  <UserEditor {...props} user={u} />
                )}
              </div>
            </div>
          ))}
        </div>
      )}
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
  const save = useMutation({
    mutationFn: (body: AuditPolicy & { confirm: boolean }) =>
      api("audit/retention", body, session.csrf),
    onSuccess: async () => {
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
        onChange={() => save.reset()}
        onSubmit={(e) => {
          e.preventDefault();
          const data = new FormData(e.currentTarget);
          save.mutate({
            days: Number(data.get("days")),
            mode,
            confirm: mode !== "keep" && data.has("confirm"),
          });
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
        {mode !== "keep" && (
          <label className="toggle">
            <input type="checkbox" name="confirm" required />I understand that
            expired events will be archived or removed
          </label>
        )}
        <p className="hint">
          Archives stay in the launcher data directory outside state backups.
          Copy them separately if you need to retain them.
        </p>
        <Feedback error={save.error} />
        <button disabled={save.isPending}>Save audit retention</button>
        {save.isSuccess && <small role="status">Retention policy saved</small>}
      </form>
    </section>
  );
}
export function Audit({ session }: { session: Session }) {
  const { data, error } = useQuery({
    queryKey: ["audit"],
    queryFn: () => api<Event[]>("audit"),
    refetchInterval: 15000,
  });
  const retention = useQuery({
    queryKey: ["audit-retention"],
    queryFn: () => api<AuditPolicy>("audit/retention"),
  });
  return (
    <>
      <h1>Audit log</h1>
      <p>Last 200 events in UTC.</p>
      <Feedback error={error ?? retention.error} />
      {retention.data && (
        <AuditRetention session={session} policy={retention.data} />
      )}
      {data && (
        <div className="rows">
          {data.map((e, i) => (
            <div className="env" key={i}>
              <strong>{e.actor}</strong>
              <code>{e.action}</code>
              {e.target}
              <span>{e.outcome}</span>
              {e.source && <span>from {e.source}</span>}
              <span>{e.time}</span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
