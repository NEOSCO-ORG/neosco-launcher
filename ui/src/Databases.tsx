import { useDraft } from "./drafts";
import { KeyField } from "./FormFields";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { ArrowLeft, X } from "lucide-react";
import { api, queries, type Session, type Environment } from "./api";
import { ModalDialog } from "./ModalDialog";
import {
  ConfirmDialog,
  DataTable,
  Feedback,
  QueryState,
  StatusRegion,
  TargetNodeBadge,
} from "./shared";

const Backups = lazy(() =>
  import("./Backups").then((m) => ({ default: m.Backups })),
);

const engines = {
  sqlite: "SQLite",
  postgres: "PostgreSQL",
  sqlserver: "SQL Server",
  oracle: "Oracle",
  mysql: "MySQL",
  mariadb: "MariaDB",
};
type Engine = keyof typeof engines;
type Profile = {
  key: string;
  engine: Engine;
  host?: string;
  database?: string;
  user?: string;
  port?: number;
  localPlaintext?: boolean;
};
type Result = {
  columns: string[];
  rows: (string | null)[][];
  truncated: boolean;
  affected?: number;
};
type Props = { session: Session; path: string };

function Connect({ session, path, profile }: Props & { profile?: Profile }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [engine, change] = useState<Engine>(profile?.engine ?? "sqlite");
  const save = useMutation({
    gcTime: 0,
    mutationFn: (form: FormData) =>
      api(
        path,
        {
          create: !profile,
          profile: {
            key: profile?.key ?? form.get("key"),
            engine,
            ...(engine === "sqlite"
              ? {}
              : {
                  host: form.get("host"),
                  port: Number(form.get("port")),
                  database: form.get("database"),
                  user: form.get("user"),
                  localPlaintext: form.has("localPlaintext"),
                }),
          },
          password: form.get("password") ?? "",
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["databases", path] });
    },
  });
  const [openKey, setOpenKey] = useState(0);
  return (
    <>
      <button
        className={profile ? "" : "primary"}
        onClick={() => {
          change(profile?.engine ?? "sqlite");
          save.reset();
          setOpenKey((n) => n + 1);
          dialog.current?.showModal();
        }}
      >
        {profile ? "Connection settings" : "Add database"}
      </button>
      <ModalDialog
        dialogRef={dialog}
        preventCancel={save.isPending}
        onClose={() => {
          dialog.current?.querySelector("form")?.reset();
          if (!save.isPending) save.reset();
        }}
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
                <h2 id={titleId}>{profile?.key ?? "Add database"}</h2>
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
            {!profile && (
              <>
                <label>
                  Database key
                  <KeyField name="key" />
                </label>
                <label>
                  Engine
                  <select
                    value={engine}
                    onChange={(e) => change(e.target.value as Engine)}
                  >
                    {Object.entries(engines).map(([key, label]) => (
                      <option key={key} value={key}>
                        {label}
                      </option>
                    ))}
                  </select>
                </label>
              </>
            )}
            {engine === "sqlite" ? (
              <p>
                Create a private database file for this environment. No network
                listener or public route is created.
              </p>
            ) : (
              <fieldset key={engine}>
                <legend>Connection</legend>
                <label>
                  Host
                  <input
                    name="host"
                    defaultValue={profile?.host}
                    required
                    placeholder="db.example.test"
                    pattern="[A-Za-z0-9][A-Za-z0-9.\-]{0,252}|[A-Fa-f0-9.]*:[A-Fa-f0-9:.]+"
                    title="Enter a hostname or IP address. Set the port separately."
                  />
                </label>
                <label>
                  Port
                  <input
                    name="port"
                    type="number"
                    min={1}
                    max={65535}
                    defaultValue={
                      profile?.port ??
                      (engine === "postgres"
                        ? 5432
                        : engine === "sqlserver"
                          ? 1433
                          : engine === "oracle"
                            ? 1521
                            : 3306)
                    }
                    required
                  />
                </label>
                <label>
                  {engine === "oracle" ? "Service name" : "Database name"}
                  <input
                    name="database"
                    maxLength={128}
                    defaultValue={profile?.database}
                    required
                  />
                </label>
                <label>
                  Username
                  <input
                    name="user"
                    maxLength={128}
                    autoComplete="off"
                    defaultValue={profile?.user}
                    required
                  />
                </label>
                <label>
                  Password
                  <input
                    name="password"
                    type="password"
                    required={!profile}
                    autoComplete="new-password"
                    placeholder={
                      profile ? "Required after connection changes" : ""
                    }
                  />
                </label>
                <label className="toggle">
                  <input
                    name="localPlaintext"
                    type="checkbox"
                    defaultChecked={profile?.localPlaintext}
                  />
                  Allow plaintext on a loopback IP
                </label>
                <p className="hint">
                  Use an account limited to this database. Outside loopback, the
                  server must present a trusted TLS certificate.
                  {engine === "oracle" &&
                    " Oracle backups and restores use compatible exp and imp client tools."}
                  {engine === "sqlserver" &&
                    " SQL Server backups use mssql-scripter and restores use sqlcmd."}
                </p>
              </fieldset>
            )}
            <Feedback error={save.error} />
            <button disabled={save.isPending} className="primary">
              {save.isPending
                ? "Checking…"
                : engine === "sqlite"
                  ? "Create database"
                  : "Test and save"}
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}

function DeleteDatabase({
  session,
  path,
  profile,
}: Props & { profile: Profile }) {
  const [open, setOpen] = useState(false);
  const remove = useMutation({
    mutationFn: (confirm: boolean) =>
      api(path + "/" + profile.key + "/delete", { confirm }, session.csrf),
    onSuccess: async () => {
      setOpen(false);
      await queries.invalidateQueries({ queryKey: ["databases", path] });
    },
  });
  const sqlite = profile.engine === "sqlite";
  return (
    <>
      <button
        onClick={() => {
          remove.reset();
          setOpen(true);
        }}
      >
        Delete database
      </button>
      <ConfirmDialog
        open={open}
        ariaLabel="Delete database"
        title={`Delete ${profile.key}`}
        message={
          sqlite
            ? "This removes the database profile, stored credential, backup schedule, backup history, launcher-managed backup files and the SQLite database file under the launcher data directory. Audit records are retained. This action cannot be undone."
            : "This removes the database profile, stored password, backup schedule, backup history and launcher-managed backup files. The external database server and its data are retained. Audit records are retained. This action cannot be undone."
        }
        checkboxLabel="I understand the profile, history and launcher-managed files will be removed"
        isPending={remove.isPending}
        error={remove.error}
        confirmLabel="Confirm deletion"
        pendingLabel="Deleting…"
        confirmAriaLabel="Confirm deletion"
        danger
        onClose={() => setOpen(false)}
        onConfirm={() => remove.mutate(true)}
      />
    </>
  );
}

function download(key: string, result: Result, csv: boolean) {
  const quote = (v: string | null) => {
    const text = v ?? "";
    return (
      '"' +
      (/^[\s]*[=+@-]|^[\t\r\n]/.test(text) ? "'" : "") +
      text.replaceAll('"', '""') +
      '"'
    );
  };
  const data = csv
    ? [result.columns, ...result.rows]
        .map((row) => row.map(quote).join(","))
        .join("\r\n")
    : JSON.stringify(result, null, 2);
  const url = URL.createObjectURL(
    new Blob([data], {
      type: csv ? "text/csv;charset=utf-8" : "application/json",
    }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = key + (csv ? ".csv" : ".json");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function Console({ profile, path, session }: Props & { profile: Profile }) {
  const text = useDraft<string>("sql", path, JSON.stringify(profile));
  const [sql, changeSql] = useState(() => text.read() ?? "SELECT 1");
  const [write, enable] = useState(false);
  const [pendingWrite, setPendingWrite] = useState<FormData | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const run = useMutation({
    gcTime: 0,
    mutationFn: ({
      operation,
      form,
      allowWrite,
    }: {
      operation: string;
      form?: FormData;
      allowWrite?: boolean;
    }) => {
      controller.current = new AbortController();
      return api<Result | undefined>(
        path + "/" + profile.key + "/" + operation,
        form
          ? {
              sql: form.get("sql"),
              write: allowWrite ?? false,
              limit: Number(form.get("limit")),
              timeout: Number(form.get("timeout")),
            }
          : {},
        session.csrf,
        controller.current.signal,
      );
    },
    onSettled: () => {
      controller.current = null;
      enable(false);
    },
  });
  const result = run.data;
  return (
    <section className="site">
      <div className="titlebar">
        <h2>{profile.key}</h2>
        <strong>{engines[profile.engine]}</strong>
      </div>
      {profile.host && (
        <code>
          {profile.user} · {profile.host}:{profile.port} / {profile.database}
        </code>
      )}
      <div className="flex gap-2 flex-wrap">
        <button
          disabled={run.isPending}
          onClick={() => run.mutate({ operation: "check" })}
        >
          Test connection
        </button>
        <button
          disabled={run.isPending}
          onClick={() => run.mutate({ operation: "schema" })}
        >
          Browse schema
        </button>
        {session.global && profile.engine !== "sqlite" && (
          <Connect path={path} profile={profile} session={session} />
        )}
        <DeleteDatabase path={path} profile={profile} session={session} />
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          if (write) {
            run.reset();
            setPendingWrite(form);
            return;
          }
          run.mutate({
            operation: "query",
            form,
            allowWrite: false,
          });
        }}
      >
        <label>
          SQL statement
          <textarea
            name="sql"
            rows={4}
            value={sql}
            onChange={(e) => {
              const next = e.target.value;
              changeSql(next);
              text.write(next);
              run.reset();
            }}
            required
            maxLength={6000}
            disabled={run.isPending}
          />
        </label>
        <div className="flex gap-2 flex-wrap">
          <label>
            Row limit
            <input
              type="number"
              name="limit"
              min={1}
              max={5000}
              defaultValue={500}
              required
            />
          </label>
          <label>
            Timeout in seconds
            <input
              type="number"
              name="timeout"
              min={1}
              max={120}
              defaultValue={30}
              required
            />
          </label>
        </div>
        <label className="toggle">
          <input
            type="checkbox"
            checked={write}
            disabled={run.isPending}
            onChange={(e) => enable(e.target.checked)}
          />
          Enable writes for one statement
        </label>
        <p className="hint">
          {write
            ? "Changes commit immediately. Check the database and statement before running."
            : "Read only. Run one SELECT or WITH statement."}
        </p>
        {run.isPending ? (
          <button type="button" onClick={() => controller.current?.abort()}>
            Cancel request
          </button>
        ) : (
          <button className={write ? "danger-action" : "primary"}>
            {write ? "Run and commit" : "Run query"}
          </button>
        )}
      </form>
      <ConfirmDialog
        open={pendingWrite !== null}
        title={`Run write query on ${profile.key}?`}
        targetContext={
          <p className="hint">
            Database: <strong>{profile.key}</strong> ({engines[profile.engine]}
            {profile.database ? ` · ${profile.database}` : ""})
          </p>
        }
        impact={
          <p>
            This SQL statement will execute with write access and commit changes
            immediately on <strong>{profile.key}</strong>.
          </p>
        }
        confirmLabel="Run and commit"
        isPending={run.isPending}
        error={run.error?.name === "AbortError" ? null : run.error}
        onClose={() => {
          run.reset();
          setPendingWrite(null);
        }}
        onConfirm={() => {
          if (!pendingWrite) return;
          run.mutate(
            { operation: "query", form: pendingWrite, allowWrite: true },
            {
              onSuccess: () => setPendingWrite(null),
            },
          );
        }}
      />
      <Feedback
        error={
          pendingWrite !== null || run.error?.name === "AbortError"
            ? null
            : run.error
        }
      />
      <StatusRegion as="p">
        {run.error?.name === "AbortError"
          ? "Request cancelled. Verify the outcome of any write."
          : null}
      </StatusRegion>
      {run.isSuccess && !result && <p role="status">Connection verified</p>}
      {result && result.affected !== undefined && (
        <p role="status">
          {result.affected} {result.affected === 1 ? "row" : "rows"} affected
        </p>
      )}
      <div
        className={
          result && !run.isPending && result.affected === undefined
            ? "titlebar"
            : "sr-only"
        }
      >
        <StatusRegion>
          {result && !run.isPending && result.affected === undefined && (
            <strong>
              {result.rows.length} {result.rows.length === 1 ? "row" : "rows"}
              {result.truncated ? " · limit reached" : ""}
            </strong>
          )}
        </StatusRegion>
        {result && !run.isPending && result.affected === undefined && (
          <div className="flex gap-2">
            <button onClick={() => download(profile.key, result, true)}>
              Export CSV
            </button>
            <button onClick={() => download(profile.key, result, false)}>
              Export JSON
            </button>
          </div>
        )}
      </div>
      {result && result.affected === undefined && (
        <DataTable
          regionLabel={`SQL query results for ${profile.key}`}
          caption={`SQL query results for ${profile.key}`}
          rows={result.rows}
          columns={result.columns.map((name, j) => ({
            key: `${j}-${name}`,
            header:
              run.variables?.operation === "schema"
                ? ((
                    {
                      table_schema: "Schema",
                      table_name: "Table",
                      column_name: "Column",
                      data_type: "Type",
                    } as Record<string, string>
                  )[name.toLowerCase()] ?? name)
                : name,
            render: (row: (string | null)[]) => row[j] ?? <em>NULL</em>,
          }))}
        />
      )}
    </section>
  );
}

export function Databases({
  env,
  session,
  back,
}: {
  env: Environment;
  session: Session;
  back: () => void;
}) {
  const path = "environments/" + env.key + "/databases";
  const databases = useQuery({
    queryKey: ["databases", path, session.username],
    queryFn: () => api<Profile[]>(path),
  });
  const database = useDraft<string>("active-db", path);
  const [active, select] = useState(() => database.read() ?? "");
  const admin = session.global || session.roles[env.key] === "admin";
  return (
    <>
      <button className="back" onClick={back}>
        <ArrowLeft size={16} /> Applications
      </button>
      <div className="titlebar">
        <h1>Databases</h1>
        {session.global && <Connect path={path} session={session} />}
      </div>
      <p>
        Private connections for {env.name}. Query results may contain sensitive
        data.
      </p>
      <QueryState
        isPending={databases.isPending}
        isFetching={databases.isFetching}
        error={databases.error}
        data={databases.data}
        dataUpdatedAt={databases.dataUpdatedAt}
        refetch={databases.refetch}
        loadingLabel="Loading databases…"
        empty={
          <div className="empty">
            <h2>No databases connected</h2>
            <p>
              {session.global
                ? "Use Add database above to create a managed SQLite database or connect an existing PostgreSQL, SQL Server, Oracle, MySQL, or MariaDB server for this environment."
                : "A global administrator can use Add database to create a managed SQLite database or connect an existing database server for this environment."}
            </p>
          </div>
        }
      >
        {(data) => {
          const profile = data.find((d) => d.key === active) ?? data[0]!;
          return (
            <>
              <label>
                Current database
                <select
                  value={profile.key}
                  onChange={(e) => {
                    database.write(e.target.value);
                    select(e.target.value);
                  }}
                >
                  {data.map((d) => (
                    <option value={d.key} key={d.key}>
                      {d.key} · {engines[d.engine]}
                    </option>
                  ))}
                </select>
              </label>
              {admin && (
                <Console
                  key={JSON.stringify(profile)}
                  profile={profile}
                  path={path}
                  session={session}
                />
              )}
              <Suspense fallback={<p role="status">Loading backups…</p>}>
                <Backups
                  network={profile.engine !== "sqlite"}
                  key={profile.key}
                  session={session}
                  path={path + "/" + profile.key}
                  target={env.key + "/" + profile.key}
                  admin={admin}
                />
              </Suspense>
            </>
          );
        }}
      </QueryState>
    </>
  );
}
