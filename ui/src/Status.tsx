import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

type StatusView = {
  enabled: boolean;
  title: string;
  environments: {
    key: string;
    name: string;
    visible: boolean;
    apps: { key: string; kind: string; visible: boolean }[];
  }[];
};

function StatusForm({ session, data }: { session: Session; data: StatusView }) {
  const save = useMutation({
    mutationFn: (body: {
      enabled: boolean;
      title: string;
      environments: string[];
      applications: string[];
    }) => api("status", body, session.csrf),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["status"] });
    },
  });
  return (
    <form
      key={JSON.stringify(data)}
      onChange={() => save.reset()}
      onSubmit={(e) => {
        e.preventDefault();
        const form = new FormData(e.currentTarget);
        save.mutate({
          enabled: form.has("enabled"),
          title: String(form.get("title") ?? ""),
          environments: form.getAll("environment").map(String),
          applications: form.getAll("application").map(String),
        });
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
        names and application keys. Database applications are never listed.
      </p>
      <p className="hint">
        Select both an environment and its applications to publish them. Leaving
        an item unchecked hides it even while other items remain visible.
      </p>
      {data.environments.length === 0 && <p>No environments yet.</p>}
      {data.environments.map((env) => (
        <fieldset key={env.key}>
          <legend>{env.name}</legend>
          <label className="toggle">
            <input
              type="checkbox"
              name="environment"
              value={env.key}
              defaultChecked={env.visible}
            />
            Show {env.name} on the public status page
          </label>
          {env.apps.map((app) => (
            <label className="toggle" key={app.key}>
              <input
                type="checkbox"
                name="application"
                value={env.key + "/" + app.key}
                defaultChecked={app.visible}
              />
              Show {app.key} ({app.kind})
            </label>
          ))}
        </fieldset>
      ))}
      <Feedback error={save.error} />
      <button className="primary" disabled={save.isPending}>
        Save public status
      </button>
      {save.isSuccess && <small role="status">Public status saved</small>}
    </form>
  );
}

export function PublicStatus({ session }: { session: Session }) {
  const { data, error } = useQuery({
    queryKey: ["status"],
    queryFn: () => api<StatusView>("status"),
  });
  return (
    <>
      <h1>Public status</h1>
      <p>
        Publish an optional unauthenticated status page on the public listener.
      </p>
      <Feedback error={error} />
      {data && (
        <section className="site">
          <StatusForm session={session} data={data} />
        </section>
      )}
    </>
  );
}
