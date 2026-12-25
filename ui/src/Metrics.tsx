import { navigateRoute, useLauncherRoute } from "./navigation";
import { Telemetry } from "./Telemetry";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { api, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { Feedback, JumpTo, LiveUpdateControl, QueryState } from "./shared";

type AppMetrics = {
  environment: string;
  app: string;
  active: boolean;
  maintenance: boolean;
  processAlive?: boolean;
  requests: number;
  clientErrors: number;
  serverErrors: number;
  inFlight: number;
  seconds: number;
};
type Snapshot = {
  apps: AppMetrics[];
  launcher?: {
    heapBytes: number;
    goroutines: number;
    uptimeSeconds: number;
    scrape: boolean;
  };
};

export function Metrics({ session }: { session: Session }) {
  const remote = !!useLauncherRoute().launcher;
  const [paused, setPaused] = useState(false);
  const metrics = useQuery({
    queryKey: ["metrics", session.username],
    queryFn: () => api<Snapshot>("metrics"),
    refetchInterval: paused ? false : 5000,
  });
  const { dataUpdatedAt, isFetching, refetch } = metrics;
  const token = useRef<HTMLInputElement>(null);
  const [confirming, setConfirming] = useState<
    { action: "enable"; token: string } | { action: "disable" } | null
  >(null);
  const change = useMutation({
    gcTime: 0,
    mutationFn: (
      input: { action: "enable"; token: string } | { action: "disable" },
    ) =>
      api(
        "metrics",
        {
          action: input.action,
          token: input.action === "enable" ? input.token : undefined,
        },
        session.csrf,
      ),
    onSuccess: async () => {
      if (token.current) token.current.value = "";
      await metrics.refetch();
    },
  });
  return (
    <>
      <h1>Metrics</h1>
      <p>
        Request totals reset on launcher restart.{" "}
        {paused
          ? "Automatic refresh is paused."
          : "This view refreshes every five seconds."}
      </p>
      <LiveUpdateControl
        paused={paused}
        onToggle={() => setPaused((p) => !p)}
        onRefresh={() => refetch()}
        refreshing={isFetching}
        updatedAt={dataUpdatedAt}
      />
      <QueryState
        isPending={metrics.isPending}
        isFetching={metrics.isFetching}
        error={metrics.error}
        data={metrics.data}
        refetch={metrics.refetch}
        loadingLabel="Loading metrics…"
      >
        {(data) => {
          const engine = data.launcher;
          return (
            <>
              {engine && (
                <JumpTo
                  sections={{
                    "traffic-totals": "Application traffic",
                    scrape: "Prometheus",
                    telemetry: "OpenTelemetry",
                  }}
                />
              )}
              {engine && (
                <div className="metric-summary">
                  <div>
                    Uptime
                    <strong>
                      {Math.floor(engine.uptimeSeconds / 3600)}h{" "}
                      {Math.floor(engine.uptimeSeconds / 60) % 60}m
                    </strong>
                  </div>
                  <div>
                    Heap in use
                    <strong>
                      {(engine.heapBytes / 1048576).toFixed(1)} MiB
                    </strong>
                  </div>
                  <div>
                    Goroutines<strong>{engine.goroutines}</strong>
                  </div>
                </div>
              )}
              <section className="site">
                <div className="titlebar">
                  <h2 id="traffic-totals" tabIndex={-1}>
                    Application traffic
                  </h2>
                  <span>
                    Updated{" "}
                    {new Date(metrics.dataUpdatedAt).toLocaleTimeString()}
                  </span>
                </div>
                {data.apps.length === 0 ? (
                  <p>No applications in your environments.</p>
                ) : (
                  <div
                    className="results summary-table"
                    tabIndex={0}
                    role="region"
                    aria-label="Application metrics"
                  >
                    <table>
                      <thead>
                        <tr>
                          <th>Application</th>
                          <th>State</th>
                          <th>In flight</th>
                          <th>Requests</th>
                          <th>4xx</th>
                          <th>5xx</th>
                          <th>Mean time</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.apps.map((a) => (
                          <tr key={a.environment + "/" + a.app}>
                            <th scope="row">
                              <button
                                type="button"
                                className="app-link"
                                onClick={() =>
                                  navigateRoute({
                                    section: "Environments",
                                    environment: a.environment,
                                    application: a.app,
                                    view: "",
                                  })
                                }
                              >
                                {a.environment}/{a.app}
                              </button>
                            </th>
                            <td data-label="State">
                              {a.maintenance
                                ? "Maintenance"
                                : !a.active
                                  ? "Stopped"
                                  : a.processAlive === false
                                    ? "Process missing"
                                    : "Active"}
                            </td>
                            <td data-label="In flight">{a.inFlight}</td>
                            <td data-label="Requests">{a.requests}</td>
                            <td data-label="4xx">{a.clientErrors}</td>
                            <td data-label="5xx">{a.serverErrors}</td>
                            <td data-label="Mean time">
                              {a.requests
                                ? ((a.seconds * 1000) / a.requests).toFixed(1) +
                                  " ms"
                                : "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                <p className="hint">
                  Mean time covers completed requests, including streamed
                  responses. Active reports the route state. Check application
                  readiness in Environments.
                </p>
              </section>
              {engine && (
                <section className="site">
                  <div className="titlebar">
                    <h2 id="scrape" tabIndex={-1}>
                      Prometheus
                    </h2>
                    <strong>{engine.scrape ? "Enabled" : "Disabled"}</strong>
                  </div>
                  <p>
                    A bearer token grants read access to metrics across all
                    environments. Use a dedicated random token of 32 to 128
                    letters, digits, hyphens or underscores.
                  </p>
                  <code>
                    {remote
                      ? "/neosco-launcher/metrics (on the remote launcher host)"
                      : window.location.origin + "/neosco-launcher/metrics"}
                  </code>
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      const next = {
                        action: "enable" as const,
                        token: token.current?.value ?? "",
                      };
                      if (!engine.scrape) {
                        change.mutate(next);
                        return;
                      }
                      change.reset();
                      setConfirming(next);
                    }}
                  >
                    <label>
                      New scrape token
                      <input
                        ref={token}
                        type="password"
                        autoComplete="new-password"
                        required
                        minLength={32}
                        maxLength={128}
                        pattern="[a-zA-Z0-9_\-]{32,128}"
                      />
                    </label>
                    <div className="actions">
                      <button disabled={change.isPending}>
                        {engine.scrape ? "Rotate token" : "Enable scraping"}
                      </button>
                      {engine.scrape && (
                        <button
                          type="button"
                          disabled={change.isPending}
                          onClick={() => {
                            change.reset();
                            setConfirming({ action: "disable" });
                          }}
                        >
                          Disable scraping
                        </button>
                      )}
                    </div>
                    <Feedback error={change.error} />
                  </form>
                  <ConfirmDialog
                    open={Boolean(confirming)}
                    title={
                      confirming?.action === "enable"
                        ? "Rotate scrape token"
                        : "Disable Prometheus scraping"
                    }
                    message={
                      confirming?.action === "enable"
                        ? "Replace the current Prometheus scrape token and revoke it immediately?"
                        : "Revoke the current scrape token and disable Prometheus scraping?"
                    }
                    hint={
                      confirming?.action === "enable"
                        ? "Scrapers using the previous bearer token will receive authentication errors until updated."
                        : "The /neosco-launcher/metrics endpoint will reject scrape requests until a new token is configured."
                    }
                    confirmLabel={
                      confirming?.action === "enable"
                        ? "Rotate token"
                        : "Disable scraping"
                    }
                    pendingLabel={
                      confirming?.action === "enable"
                        ? "Rotating…"
                        : "Disabling…"
                    }
                    danger
                    isPending={change.isPending}
                    error={confirming ? change.error : null}
                    onConfirm={() => {
                      if (!confirming) return;
                      change.mutate(confirming, {
                        onSuccess: () => setConfirming(null),
                      });
                    }}
                    onClose={() => {
                      setConfirming(null);
                      if (!change.isPending) change.reset();
                    }}
                  />
                </section>
              )}
              {engine && <Telemetry session={session} />}
            </>
          );
        }}
      </QueryState>
    </>
  );
}
