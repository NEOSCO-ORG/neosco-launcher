import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

type Snapshot = {
  id: string;
  actor: string;
  created: string;
  size: number;
  digest: string;
  encrypted: boolean;
};
type Props = { session: Session; path: string; target: string; admin: boolean };

function Action({
  session,
  path,
  target,
  entry,
}: {
  session: Session;
  path: string;
  target: string;
  entry?: Snapshot;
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
          onSubmit={(e) => {
            e.preventDefault();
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
                This replaces all data in <strong>{target}</strong> with the
                snapshot from {new Date(entry.created).toLocaleString()}. Pause
                external writers and take a current backup first.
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
export function Backups({ session, path, target, admin }: Props) {
  const { data, error } = useQuery({
    queryKey: ["backups", path, session.username],
    queryFn: () => api<Snapshot[]>(path + "/backups"),
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Backups</h2>
        <Action session={session} path={path} target={target} />
      </div>
      <Feedback error={error} />
      {data?.length === 0 && <p>No backups yet.</p>}
      {data?.map((item) => (
        <div key={item.id} className="release">
          <strong>
            {new Date(item.created).toLocaleString()} ·{" "}
            {item.encrypted ? "Encrypted" : "Unencrypted"}
          </strong>
          <span>
            {item.actor} · {item.size.toLocaleString()} bytes
          </span>
          <code>SHA-256 {item.digest}</code>
          {admin && (
            <Action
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
