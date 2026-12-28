import { useMutation, useQuery } from "@tanstack/react-query";
import { useId } from "react";
import { api, type Session } from "./api";
import { Feedback, QueryState, StatusRegion } from "./shared";

type Probe = { kind: "source" | "database"; environment: string; key: string };
type Check = {
  name: string;
  status: "passed" | "failed" | "inactive" | "unchecked";
  detail: string;
  probe?: Probe;
};
type Props = { session: Session };
const labels = {
  passed: "Passed",
  failed: "Action needed",
  inactive: "Inactive",
  unchecked: "Not tested",
};
function Result({ session, check }: { check: Check } & Props) {
  const nameId = useId();
  const actionId = useId();
  const test = useMutation({
    mutationFn: (probe: Probe) =>
      api<Check[]>("diagnostics", probe, session.csrf),
  });
  const row = test.data?.[0] ?? check;
  const probe = check.probe;
  return (
    <li>
      <div>
        <strong id={nameId}>{row.name}</strong>
        <span className={"verdict " + row.status}>{labels[row.status]}</span>
        <p>{row.detail}</p>
        <Feedback error={test.error} />
      </div>
      {probe && (
        <button
          disabled={test.isPending}
          onClick={() => test.mutate(probe)}
          aria-labelledby={`${actionId} ${nameId}`}
        >
          <span id={actionId}>
            {test.isPending ? "Testing…" : "Test connection"}
          </span>
        </button>
      )}
    </li>
  );
}
export function Diagnostics({ session }: Props) {
  const run = useMutation({
    mutationFn: () =>
      api<Check[]>("diagnostics", { kind: "local" }, session.csrf),
  });
  const results = run.data;
  const failed = results?.filter((r) => r.status === "failed").length;
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="diagnostics" tabIndex={-1}>
          Diagnostics
        </h2>
        <button onClick={() => run.mutate()} disabled={run.isPending}>
          {run.isPending ? "Checking…" : "Run local checks"}
        </button>
      </div>
      <p>
        Check storage, listeners, certificates, backup tools and recent alert
        delivery. Test each saved connection separately to contact its server.
      </p>
      <Feedback error={run.error} />
      <StatusRegion as="p">
        {results
          ? `${failed ? `${failed} local checks need attention.` : "Local checks complete."} Checked at ${new Date(run.submittedAt).toLocaleTimeString()}.`
          : null}
      </StatusRegion>
      {results && (
        <ul className="diagnostics">
          {results.map((row) => (
            <Result
              session={session}
              key={`${run.submittedAt}:${row.name}`}
              check={row}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

type LoggingView = { level: string; file: string };
export function LauncherLogs({ session }: Props) {
  const view = useQuery({
    queryKey: ["logging"],
    queryFn: () => api<LoggingView>("logging"),
  });
  const save = useMutation({
    mutationFn: (level: string) => api("logging", { level }, session.csrf),
    onSuccess: async () => {
      await view.refetch();
    },
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="launcher-logs" tabIndex={-1}>
          Launcher logs
        </h2>
        <strong>{view.data?.level ?? ""}</strong>
      </div>
      <p>
        Structured JSON log lines are written to stderr and rotated under the
        private data directory. The current file rotates at 5 MiB and keeps
        three older files.
      </p>
      <Feedback error={save.error} />
      <QueryState
        isPending={view.isPending}
        isFetching={view.isFetching}
        error={view.error}
        data={view.data}
        dataUpdatedAt={view.dataUpdatedAt}
        refetch={view.refetch}
        loadingLabel="Loading log settings…"
      >
        {(data) => (
          <form
            key={data.level}
            onChange={() => save.reset()}
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(
                String(new FormData(e.currentTarget).get("level") ?? ""),
              );
            }}
          >
            <label>
              Log level
              <select name="level" defaultValue={data.level} required>
                <option value="debug">Debug</option>
                <option value="info">Info</option>
                <option value="warn">Warn</option>
                <option value="error">Error</option>
              </select>
            </label>
            <p className="hint">
              Log file: <code>{data.file}</code>
            </p>
            <button disabled={save.isPending}>Save log level</button>
            <StatusRegion as="small">
              {save.isSuccess ? "Log level saved" : null}
            </StatusRegion>
          </form>
        )}
      </QueryState>
    </section>
  );
}
