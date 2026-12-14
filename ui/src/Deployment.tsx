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
type Target = { key: string; kind: string; desired?: { release?: Approval } };
export function Deployment({
  session,
  env,
  release,
  app,
  rollback,
  available = [],
}: {
  session: Session;
  env: Environment;
  release: Approval;
  app?: string;
  rollback?: number;
  available?: string[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, toggle] = useState(false);
  const [existing, select] = useState(app ?? "");
  const base = "environments/" + env.key;
  const targets = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () => api<{ apps: Target[] }>(base + "/apps"),
    enabled: open && !app,
  });
  const binding = app
    ? release
    : targets.data?.apps.find((a) => a.key === existing)?.desired?.release;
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
          create: !existing,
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
  const action = rollback
    ? "Roll back"
    : app
      ? "Start release"
      : "Review deployment";
  return (
    <>
      <button
        disabled={deploy.isPending}
        onClick={() => {
          deploy.reset();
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
              <select value={existing} onChange={(e) => select(e.target.value)}>
                <option value="">New site</option>
                {targets.data?.apps
                  .filter((a) => {
                    const r = a.desired?.release;
                    return (
                      a.kind === "static" &&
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
          {!existing ? (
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
            <p>
              This switches the site at /{env.key}/{existing}/ after
              verification.
            </p>
          )}
          <p className="hint">
            Only deploy trusted standalone sites. This action publishes the
            selected files and leaves databases unchanged.
          </p>
          <Feedback error={deploy.error ?? targets.error} />
          <button className="primary" disabled={deploy.isPending}>
            {deploy.isPending
              ? "Verifying package…"
              : rollback
                ? "Confirm rollback"
                : "Deploy site"}
          </button>
        </form>
      </dialog>
    </>
  );
}
