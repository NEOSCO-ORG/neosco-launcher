import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";
import { ConfirmActionDialog } from "./ConfirmActionDialog";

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
  const dialog = useRef<HTMLDialogElement>(null);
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
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["backups", path] });
    },
  });
  return (
    <>
      <button
        disabled={save.isPending}
        onClick={() => {
          save.reset();
          set(false);
          dialog.current?.showModal();
        }}
      >
        {title}
      </button>
      {save.isSuccess && (
        <span role="status">
          {restore ? "Database restored" : "Backup created"}
        </span>
      )}
      <dialog
        ref={dialog}
        aria-label={title}
        onCancel={(e) => {
          if (save.isPending) e.preventDefault();
        }}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        <form
          onInput={(e) => matchingPassphrases(e.currentTarget)}
          onSubmit={(e) => {
            e.preventDefault();
            if (!matchingPassphrases(e.currentTarget))
              return void e.currentTarget.reportValidity();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>{title}</h2>
            <button
              disabled={save.isPending}
              type="button"
              aria-label="Close"
              onClick={() => dialog.current?.close()}
            >
              <X size={16} />
            </button>
          </div>
          {entry ? (
            <>
              <p>
                {network
                  ? "Restore to the original empty database"
                  : "Replace all data"}{" "}
                in <strong>{target}</strong> using the snapshot from{" "}
                {new Date(entry.created).toLocaleString()}. Pause external
                writers and take a current backup first.{" "}
                {network &&
                  "Network imports may leave partial data if an import fails."}
              </p>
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
                Save a consistent local copy of {target}. Keep a separate
                off-host copy for disaster recovery.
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
          <Feedback error={save.error} />
          <button disabled={save.isPending} className="primary">
            {save.isPending
              ? "Working…"
              : restore
                ? "Confirm replacement"
                : "Save backup"}
          </button>
        </form>
      </dialog>
    </>
  );
}
export function Backups({ session, path, target, admin, network }: Props) {
  const { data, error } = useQuery({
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
      <Feedback error={error} />
      {data?.length === 0 && <p>No backups yet.</p>}
      {data?.map((item) => (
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
      ))}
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
  const { data, error } = useQuery({
    queryKey: ["schedule", path, session.username],
    queryFn: () => api<Plan>(path + "/schedule"),
    refetchInterval: 60000,
  });
  return (
    <details>
      <summary>Backup schedule</summary>
      <Feedback error={error} />
      {data && (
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
            key={JSON.stringify([path, data.hours, data.keep, data.encrypted])}
          />
        </>
      )}
    </details>
  );
}
function ScheduleForm({
  session,
  path,
  plan,
}: Pick<Props, "session" | "path"> & { plan: Plan }) {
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
      <ConfirmActionDialog
        open={confirmDisable}
        title="Disable backup schedule?"
        impact={
          <p>
            Automatic backups (currently every {plan.hours} hours) will stop
            running. Existing scheduled and manual backups stay intact.
          </p>
        }
        confirmLabel="Disable schedule"
        isPending={change.isPending}
        error={change.error}
        onCancel={() => {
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
