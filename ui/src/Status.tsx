import { ConfirmDialog } from "./ConfirmDialog";
import { useLauncherRoute } from "./navigation";
import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { Feedback, QueryState, StatusRegion } from "./shared";

type StatusView = {
  address?: string;
  secure?: boolean;
  automatic?: boolean;
  enabled: boolean;
  title: string;
  environments: {
    key: string;
    name: string;
    visible: boolean;
    apps: {
      key: string;
      kind: string;
      visible: boolean;
      label?: string;
      displayName?: string;
    }[];
  }[];
};

function Visibility({ env }: { env: StatusView["environments"][number] }) {
  const [names, edit] = useState(() =>
    Object.fromEntries(env.apps.map((a) => [a.key, a.label ?? ""])),
  );
  const [shown, show] = useState(env.visible);
  const [selection, set] = useState(() =>
    env.apps.filter((a) => a.visible).map((a) => a.key),
  );
  return (
    <fieldset className="status-visibility">
      <legend>{env.name}</legend>
      <label className="toggle">
        <input
          type="checkbox"
          name="environment"
          value={env.key}
          checked={shown}
          onChange={(e) => show(e.target.checked)}
        />
        Show {env.name} on the public status page
      </label>
      <div className="status-apps">
        {env.apps.map((app) => {
          const checked = selection.includes(app.key);
          return (
            <div key={app.key}>
              <label className="toggle">
                <input
                  type="checkbox"
                  disabled={!shown}
                  checked={checked}
                  onChange={(e) =>
                    set(
                      e.target.checked
                        ? [...selection, app.key]
                        : selection.filter((v) => v !== app.key),
                    )
                  }
                />
                Show {app.displayName ? app.displayName + " · " : ""}
                {app.key} ({app.kind})
              </label>
              <input
                type="hidden"
                name={"label/" + env.key + "/" + app.key}
                value={names[app.key]}
              />
              {shown && checked && (
                <>
                  <label>
                    Public name for {app.key}
                    <input
                      maxLength={80}
                      value={names[app.key]}
                      placeholder={app.key}
                      onChange={(e) =>
                        edit({ ...names, [app.key]: e.target.value })
                      }
                    />
                  </label>
                  <small>
                    Visitors will see “{names[app.key]?.trim() || app.key}”
                  </small>
                </>
              )}
            </div>
          );
        })}
      </div>
      {selection.map((app) => (
        <input
          key={app}
          type="hidden"
          name="application"
          value={env.key + "/" + app}
        />
      ))}
      <p className="hint">
        {shown
          ? selection.length +
            " of " +
            env.apps.length +
            " applications selected."
          : "Hidden. Your app selections are kept."}
      </p>
    </fieldset>
  );
}

function StatusForm({ session, data }: { session: Session; data: StatusView }) {
  type PublicationDraft = {
    enabled: boolean;
    title: string;
    environments: string[];
    applications: string[];
    labels: Record<string, string>;
  };
  const [empty, setEmpty] = useState<PublicationDraft | null>(null);
  const save = useMutation({
    mutationFn: (body: PublicationDraft) => api("status", body, session.csrf),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["status"] });
    },
  });
  return (
    <form
      key={JSON.stringify(data)}
      onChange={() => {
        setEmpty(null);
        save.reset();
      }}
      onSubmit={(e) => {
        e.preventDefault();
        const form = new FormData(e.currentTarget);
        const environments = form.getAll("environment").map(String);
        const applications = form.getAll("application").map(String);
        const draft = {
          enabled: form.has("enabled"),
          title: String(form.get("title") ?? ""),
          environments,
          applications,
          labels: Object.fromEntries(
            Array.from(form.entries())
              .filter(([key]) => key.startsWith("label/"))
              .map(([key, value]) => [key.slice(6), String(value).trim()]),
          ),
        };
        if (
          draft.enabled &&
          !applications.some((a) => environments.includes(a.split("/")[0]))
        )
          setEmpty(draft);
        else save.mutate(draft);
      }}
    >
      <label className="toggle">
        <input type="checkbox" name="enabled" defaultChecked={data.enabled} />
        Enable public status page
      </label>
      <label>
        Public title
        <input name="title" required maxLength={80} defaultValue={data.title} />
      </label>
      <p className="hint">
        The page is served on the public listener at
        <code> /neosco-launcher/status</code> without authentication. Liveness
        and readiness probes are available at
        <code> /neosco-launcher/livez</code> and
        <code> /neosco-launcher/readyz</code>. It shows only state, environment
        names and the public names you choose. Leave a public name empty to show
        the application key. Internal display names stay private. Database
        applications are never listed.
      </p>
      <p className="hint">
        Select both an environment and its applications to publish them. Leaving
        an item unchecked hides it even while other items remain visible.
      </p>
      {data.environments.length === 0 && <p>No environments yet.</p>}
      {data.environments.map((env) => (
        <Visibility key={env.key} env={env} />
      ))}
      <Feedback error={save.error} />
      <button className="primary" disabled={save.isPending}>
        Save public status
      </button>
      <ConfirmDialog
        open={!!empty}
        title="Publish with no services?"
        message="Visitors will see a public page with no applications listed."
        impact={
          <div className="release">
            <strong>Public preview · {empty?.title}</strong>
            <span>0 visible applications</span>
          </div>
        }
        confirmLabel="Publish empty page"
        cancelLabel="Choose services"
        isPending={save.isPending}
        onClose={() => setEmpty(null)}
        onConfirm={() => {
          if (empty) save.mutate(empty);
          setEmpty(null);
        }}
      />
      <StatusRegion as="small">
        {save.isSuccess ? "Public status saved" : null}
      </StatusRegion>
    </form>
  );
}

function Publication({ data }: { data: StatusView }) {
  const remote = !!useLauncherRoute().launcher;
  const count = data.enabled
    ? data.environments
        .filter((e) => e.visible)
        .reduce((n, e) => n + e.apps.filter((a) => a.visible).length, 0)
    : 0;
  let address: URL | undefined;
  if (data.address) {
    try {
      address = new URL(
        (data.secure ? "https://" : "http://") +
          data.address +
          "/neosco-launcher/status",
      );
    } catch {
      /* listener unavailable */
    }
  }
  const local =
    !!address && /^(127\.|localhost$|\[::1\]$)/.test(address.hostname);
  const wildcard = address && ["0.0.0.0", "[::]"].includes(address.hostname);
  const thisHost =
    !remote && /^(127\.|localhost$|\[::1\]$)/.test(location.hostname);
  if (address && (wildcard || data.automatic) && !remote)
    address.hostname = location.hostname;
  const link =
    address &&
    !(
      (local && !thisHost) ||
      (remote && (wildcard || data.automatic)) ||
      (data.automatic && thisHost)
    );
  return (
    <div className="release">
      <strong>
        {data.enabled ? "Published" : "Unpublished"} · {count} visible{" "}
        {count === 1 ? "application" : "applications"}
      </strong>
      {data.enabled &&
        (link && address ? (
          <a target="_blank" rel="noreferrer" href={address.href}>
            {address.href}
          </a>
        ) : (
          <span>
            {!address
              ? "Public listener unavailable"
              : data.automatic
                ? "Use the configured HTTPS domain with /neosco-launcher/status"
                : address.href}
          </span>
        ))}
      {local && (
        <p>
          Local only. This listener accepts connections from the launcher host.
        </p>
      )}
      {wildcard && (
        <p>Use a reachable launcher hostname when sharing this link.</p>
      )}
    </div>
  );
}
export function PublicStatus({ session }: { session: Session }) {
  const status = useQuery({
    queryKey: ["status"],
    queryFn: () => api<StatusView>("status"),
  });
  return (
    <>
      <h1>Public status</h1>
      <p>
        Anyone with the public link can see the environments and applications
        you choose here.
      </p>
      <QueryState
        isPending={status.isPending}
        isFetching={status.isFetching}
        error={status.error}
        data={status.data}
        dataUpdatedAt={status.dataUpdatedAt}
        refetch={status.refetch}
        loadingLabel="Loading public status settings…"
      >
        {(data) => (
          <section className="site">
            <Publication data={data} />
            <StatusForm session={session} data={data} />
          </section>
        )}
      </QueryState>
    </>
  );
}
