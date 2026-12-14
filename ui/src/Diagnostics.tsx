import { useMutation } from "@tanstack/react-query";
import { api, type Session } from "./api";
import { Feedback } from "./shared";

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
  const test = useMutation({
    mutationFn: (probe: Probe) =>
      api<Check[]>("diagnostics", probe, session.csrf),
  });
  const row = test.data?.[0] ?? check;
  const probe = check.probe;
  return (
    <li>
      <div>
        <strong>{row.name}</strong>
        <span className={"verdict " + row.status}>{labels[row.status]}</span>
        <p>{row.detail}</p>
        <Feedback error={test.error} />
      </div>
      {probe && (
        <button
          disabled={test.isPending}
          onClick={() => test.mutate(probe)}
          aria-label={"Test " + row.name}
        >
          {test.isPending ? "Testing…" : "Test connection"}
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
        <h2>Diagnostics</h2>
        <button onClick={() => run.mutate()} disabled={run.isPending}>
          {run.isPending ? "Checking…" : "Run local checks"}
        </button>
      </div>
      <p>
        Check storage, listeners, certificates, backup tools and recent alert
        delivery. Test each saved connection separately to contact its server.
      </p>
      <Feedback error={run.error} />
      {results && (
        <>
          <p role="status">
            {failed
              ? failed + " local checks need attention."
              : "Local checks complete."}{" "}
            Checked at {new Date(run.submittedAt).toLocaleTimeString()}.
          </p>
          <ul className="diagnostics">
            {results.map((row) => (
              <Result session={session} key={row.name} check={row} />
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
