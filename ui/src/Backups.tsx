import { type RefObject, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { ConfirmDialog, Feedback, QueryState, RowActionButton } from "./shared";

type Snapshot = {
  scheduled: boolean;
  id: string;
  actor: string;
  created: string;
  size: number;
  digest: string;
  encrypted: boolean;
};
type Props = {
  session: Session;
  path: string;
  target: string;
  admin: boolean;
  network: boolean;
};

// Confirmation stays in the form. Only the original passphrase is sent.
function ConfirmPassphrase() {
  return (
    <label>
      Confirm passphrase
      <input type="password" data-repeat autoComplete="new-password" />
    </label>
  );
}
function matchingPassphrases(form: HTMLFormElement) {
  const original = form.querySelector<HTMLInputElement>(
    'input[name="password"]',
  );
  const repeat = form.querySelector<HTMLInputElement>("input[data-repeat]");
  if (!original || !repeat) return true;
  repeat.setCustomValidity(
    original.value === repeat.value
      ? ""
      : "The passphrases do not match. Enter the same passphrase twice.",
  );
  return repeat.validity.valid;
}

function Action({
  session,
  path,
  target,
  entry,
  network,
}: {
  session: Session;
  path: string;
  target: string;
  entry?: Snapshot;
  network: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [encrypt, set] = useState(false);
  const restore = !!entry;
  const title = restore ? "Restore database" : "Create backup";
  const save = useMutation({
    gcTime: 0,
    mutationFn: (fields: FormData) =>
      api(
        path + (restore ? "/restore" : "/backup"),
        {
          password: fields.get("password") ?? "",
          encrypt: !restore && encrypt,
          id: entry?.id,
          confirm: fields.get("confirm") ?? "",
        },
        session.csrf,
      ),
    onSuccess: async () => {
      setOpen(false);
      await queries.invalidateQueries({ queryKey: ["backups", path] });
    },
  });
  const snapshotContext = entry
    ? entry.digest
      ? `${new Date(entry.created).toLocaleString()} (${entry.digest.slice(0, 12)})`
      : new Date(entry.created).toLocaleString()
    : "";
  return (
    <>
      {entry ? (
        <RowActionButton
          context={snapshotContext}
          disabled={save.isPending}
          onClick={() => {
            save.reset();
            set(false);
            setOpen(true);
          }}
        >
          {title}
        </RowActionButton>
      ) : (
        <button
          disabled={save.isPending}
          onClick={() => {
            save.reset();
            set(false);
            setOpen(true);
          }}
        >
          {title}
        </button>
      )}
      {save.isSuccess && (
        <span role="status">
          {restore ? "Database restored" : "Backup created"}
        </span>
      )}
      <ConfirmDialog
        open={open}
        ariaLabel={title}
        title={title}
        message={
          entry ? (
            <>
              {network
                ? "Restore to the original empty database"
                : "Replace all data"}{" "}
              in <strong>{target}</strong> using the snapshot from{" "}
              {new Date(entry.created).toLocaleString()}. Pause external writers
              and take a current backup first.{" "}
              {network &&
                "Network imports may leave partial data if an import fails."}
            </>
          ) : undefined
        }
        isPending={save.isPending}
        error={save.error}
        confirmLabel={restore ? "Confirm replacement" : "Save backup"}
        pendingLabel="Working…"
        danger={restore}
        onClose={() => {
          setOpen(false);
          set(false);
        }}
        onInput={(form) => matchingPassphrases(form)}
        onSubmit={(form) => {
          if (!matchingPassphrases(form)) return void form.reportValidity();
          save.mutate(new FormData(form));
        }}
      >
        {entry ? (
          <>
            <label>
              Type {target} to confirm
              <input
                name="confirm"
                pattern={target.replace("/", "\\/")}
                autoComplete="off"
                required
              />
            </label>
          </>
        ) : (
          <>
            <p>
              Save a consistent local copy of {target}. Keep a separate off-host
              copy for disaster recovery.
            </p>
            <label className="toggle">
              <input
                type="checkbox"
                checked={encrypt}
                onChange={(e) => set(e.target.checked)}
              />
              Encrypt backup
            </label>
          </>
        )}
        {(entry?.encrypted || encrypt) && (
          <>
            <label>
              Backup passphrase
              <input
                type="password"
                name="password"
                minLength={16}
                required
                autoComplete="new-password"
              />
            </label>
            {!restore && <ConfirmPassphrase />}
            <p className="hint">
              Use at least 16 characters. The original passphrase is required
              for recovery and is never saved.
            </p>
          </>
        )}
      </ConfirmDialog>
    </>
  );
}
export function Backups({ session, path, target, admin, network }: Props) {
  const backups = useQuery({
    queryKey: ["backups", path, session.username],
    refetchInterval: 60000,
    queryFn: () => api<Snapshot[]>(path + "/backups"),
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Backups</h2>
        <Action
          network={network}
          session={session}
          path={path}
          target={target}
        />
      </div>
      {admin && <Schedule session={session} path={path} />}
      <QueryState
        isPending={backups.isPending}
        isFetching={backups.isFetching}
        error={backups.error}
        data={backups.data}
        dataUpdatedAt={backups.dataUpdatedAt}
        refetch={backups.refetch}
        loadingLabel="Loading backups…"
        empty={<p>No backups yet.</p>}
      >
        {(data) =>
          data.map((item) => (
            <div key={item.id} className="release">
              <strong>
                {new Date(item.created).toLocaleString()} ·{" "}
                {item.encrypted ? "Encrypted" : "Unencrypted"}
              </strong>
              <span>
                {item.scheduled ? "Scheduled" : "Manual"} · {item.actor} ·{" "}
                {item.size.toLocaleString()} bytes
              </span>
              <code>SHA-256 {item.digest}</code>
              {admin && (
                <Action
                  network={network}
                  session={session}
                  path={path}
                  target={target}
                  entry={item}
                />
              )}
            </div>
          ))
        }
      </QueryState>
    </section>
  );
}

type Plan = {
  missing?: string[];
  hours: number;
  keep: number;
  next: number;
  outcome: string;
  encrypted: boolean;
};
function Schedule({ session, path }: Pick<Props, "session" | "path">) {
  const summaryRef = useRef<HTMLElement>(null);
  const schedule = useQuery({
    queryKey: ["schedule", path, session.username],
    queryFn: () => api<Plan>(path + "/schedule"),
    refetchInterval: 60000,
  });
  return (
    <details>
      <summary ref={summaryRef}>Backup schedule</summary>
      <QueryState
        isPending={schedule.isPending}
        isFetching={schedule.isFetching}
        error={schedule.error}
        data={schedule.data}
        dataUpdatedAt={schedule.dataUpdatedAt}
        refetch={schedule.refetch}
        loadingLabel="Loading backup schedule…"
      >
        {(data) => (
          <>
            <p role="status">
              {data.hours
                ? `Every ${data.hours} h · Next backup ${new Date(data.next * 1000).toLocaleString()} · ${data.encrypted ? "Encrypted" : "Unencrypted"} · Last run ${data.outcome || "pending"}`
                : "Schedule disabled"}
            </p>
            {data.missing?.map((issue) => (
              <p role="alert" key={issue}>
                {issue}
              </p>
            ))}
            <ScheduleForm
              session={session}
              path={path}
              plan={data}
              fallbackFocusRef={summaryRef}
              key={JSON.stringify([
                path,
                data.hours,
                data.keep,
                data.encrypted,
              ])}
            />
          </>
        )}
      </QueryState>
    </details>
  );
}
function ScheduleForm({
  session,
  path,
  plan,
  fallbackFocusRef,
}: Pick<Props, "session" | "path"> & {
  plan: Plan;
  fallbackFocusRef: RefObject<HTMLElement | null>;
}) {
  const [encrypt, set] = useState(plan.encrypted);
  const [confirmDisable, setConfirmDisable] = useState(false);
  const password = useRef<HTMLInputElement>(null);
  const change = useMutation({
    gcTime: 0,
    mutationFn: (fields: FormData | null) =>
      api(
        path + "/schedule",
        fields
          ? {
              hours: Number(fields.get("hours")),
              keep: Number(fields.get("keep")),
              encrypt,
              password: fields.get("password") ?? "",
            }
          : { hours: 0 },
        session.csrf,
      ),
    onSuccess: async () => {
      if (password.current) {
        password.current.value = "";
        const repeat =
          password.current.form?.querySelector<HTMLInputElement>(
            "input[data-repeat]",
          );
        if (repeat) repeat.value = "";
      }
      await queries.invalidateQueries({ queryKey: ["schedule", path] });
    },
  });
  return (
    <>
      <form
        onInput={(e) => matchingPassphrases(e.currentTarget)}
        onSubmit={(e) => {
          e.preventDefault();
          if (!matchingPassphrases(e.currentTarget))
            return void e.currentTarget.reportValidity();
          change.mutate(new FormData(e.currentTarget));
        }}
      >
        <label>
          Interval in hours
          <input
            type="number"
            name="hours"
            min={1}
            max={8760}
            defaultValue={plan.hours || 24}
            required
          />
        </label>
        <label>
          Scheduled copies to keep
          <input
            type="number"
            name="keep"
            min={1}
            max={365}
            defaultValue={plan.keep || 7}
            required
          />
        </label>
        <p className="hint">
          Each successful run removes older scheduled copies beyond this limit.
          Manual backups are always kept.
        </p>
        <label className="toggle">
          <input
            type="checkbox"
            checked={encrypt}
            onChange={(e) => set(e.target.checked)}
          />
          Encrypt scheduled backups
        </label>
        {encrypt && (
          <>
            <label>
              Schedule passphrase
              <input
                ref={password}
                name="password"
                type="password"
                minLength={16}
                autoComplete="new-password"
                required={!plan.encrypted}
              />
            </label>
            <ConfirmPassphrase />
            <p className="hint">
              {plan.encrypted &&
                "Leave both fields blank to keep the current key. "}
              Use at least 16 characters. Keep the original passphrase for each
              backup.
            </p>
          </>
        )}
        <Feedback error={confirmDisable ? null : change.error} />
        <button className="primary" disabled={change.isPending}>
          Save schedule
        </button>
        {plan.hours > 0 && (
          <button
            type="button"
            disabled={change.isPending}
            onClick={() => {
              change.reset();
              setConfirmDisable(true);
            }}
          >
            Disable schedule
          </button>
        )}
      </form>
      <ConfirmDialog
        open={confirmDisable}
        title="Disable backup schedule?"
        fallbackFocusRef={fallbackFocusRef}
        impact={
          <p>
            Automatic backups (currently every {plan.hours} hours) will stop
            running. Existing scheduled and manual backups stay intact.
          </p>
        }
        confirmLabel="Disable schedule"
        isPending={change.isPending}
        error={change.error}
        onClose={() => {
          change.reset();
          setConfirmDisable(false);
        }}
        onConfirm={() =>
          change.mutate(null, {
            onSuccess: () => setConfirmDisable(false),
          })
        }
      />
    </>
  );
}
