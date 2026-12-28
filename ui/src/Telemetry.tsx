import { BaseURL } from "./FormFields";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { api, queries, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { Feedback, QueryState, StatusRegion } from "./shared";

type Status = {
  enabled: boolean;
  host?: string;
  authenticated: boolean;
  paused?: boolean;
  state: string;
  message?: string;
  auth: string;
  sample: number;
  level: string;
  trustParent: boolean;
  injectApps: boolean;
  rum: boolean;
  lastAttempt: number;
  dropped: number;
};

export function Telemetry({ session }: { session: Session }) {
  const form = useRef<HTMLFormElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [confirming, setConfirming] = useState<
    { kind: "replace"; formData: FormData } | { kind: "disable" } | null
  >(null);
  const [confirmPause, setConfirmPause] = useState(false);
  const key = ["telemetry", session.username];
  const telemetry = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<Status>("telemetry", undefined, "", signal),
    refetchInterval: 10000,
  });
  const { data } = telemetry;
  const probe = useMutation({
    mutationFn: () => api("telemetry", { action: "test" }, session.csrf),
  });
  const pause = useMutation({
    mutationFn: (action: "pause" | "resume") =>
      api<Status>("telemetry", { action }, session.csrf),
    onSuccess: async (status) => {
      probe.reset();
      await queries.cancelQueries({ queryKey: key });
      queries.setQueryData(key, status);
    },
  });
  const update = useMutation({
    gcTime: 0,
    mutationFn: (input: FormData | null) =>
      api<Status>(
        "telemetry",
        input
          ? {
              action: "enable",
              settings: {
                endpoint: input.get("endpoint"),
                token: input.get("token"),
                auth: input.get("auth"),
                level: input.get("level"),
                sample: Number(input.get("sample")),
                trustParent: input.has("trustParent"),
                injectApps: input.has("injectApps"),
                rum: input.has("rum"),
              },
            }
          : { action: "disable" },
        session.csrf,
      ),
    onSuccess: async (status) => {
      await queries.cancelQueries({ queryKey: key });
      queries.setQueryData(key, status);
      form.current?.reset();
      probe.reset();
      pause.reset();
    },
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="telemetry" ref={headingRef} tabIndex={-1}>
          OpenTelemetry
        </h2>
        <strong>{data?.state}</strong>
      </div>
      <p>
        Send metrics, traces and structured logs to an HTTPS collector every 15
        seconds. Exports include environment and application keys across this
        launcher.
      </p>
      <Feedback error={update.error ?? (confirmPause ? null : pause.error)} />
      <QueryState
        isPending={telemetry.isPending}
        isFetching={telemetry.isFetching}
        error={telemetry.error}
        data={telemetry.data}
        dataUpdatedAt={telemetry.dataUpdatedAt}
        refetch={telemetry.refetch}
        loadingLabel="Loading OpenTelemetry settings…"
      >
        {(data) => (
          <>
            {(data.enabled || data.paused) && (
              <div className="release">
                <strong>
                  Saved collector · {data.host} ·{" "}
                  {data.authenticated
                    ? data.auth === "basic"
                      ? "Basic authentication"
                      : "Bearer token"
                    : "No authentication"}
                </strong>
                {data.paused ? (
                  <p>Export paused. Settings remain saved.</p>
                ) : (
                  <span>
                    Last export ·{" "}
                    {data.state === "pending"
                      ? "Waiting for first export"
                      : data.state === "accepted"
                        ? "Accepted"
                        : "Failed"}
                  </span>
                )}
                <div className="actions">
                  {data.enabled && (
                    <button
                      disabled={
                        probe.isPending || update.isPending || pause.isPending
                      }
                      onClick={() => probe.mutate()}
                    >
                      {probe.isPending ? "Testing…" : "Test saved collector"}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={
                      pause.isPending || update.isPending || probe.isPending
                    }
                    onClick={() => {
                      if (data.paused) {
                        pause.mutate("resume");
                      } else {
                        pause.reset();
                        setConfirmPause(true);
                      }
                    }}
                  >
                    {data.paused ? "Resume export" : "Pause export"}
                  </button>
                </div>
                <p className="hint">
                  The test sends one sample metric. Pausing discards pending
                  events and keeps your settings. Already running processes keep
                  their startup settings.
                </p>
                <StatusRegion as="p">
                  {probe.isSuccess ? "Test metric accepted." : null}
                </StatusRegion>
                {probe.error && (
                  <p role="alert">
                    Collector test failed · {probe.error.message}
                  </p>
                )}
                <span>
                  Sample {data.sample}% · Log level {data.level} ·{" "}
                  {data.trustParent
                    ? "Incoming trace IDs trusted"
                    : "New trace IDs"}{" "}
                  · Process injection {data.injectApps ? "on" : "off"}
                </span>
                {data.enabled && (
                  <span>
                    {data.lastAttempt
                      ? "Last attempt " +
                        new Date(data.lastAttempt * 1000).toLocaleString()
                      : "Waiting for first export"}{" "}
                    · {data.dropped} events dropped at capacity
                    {data.rum ? " · Launcher browser RUM on" : ""}
                  </span>
                )}
                {data.state === "failed" && data.message && (
                  <p role="alert">Last failure: {data.message}</p>
                )}
              </div>
            )}
            <form
              key={[
                data.enabled,
                data.auth,
                data.rum,
                data.sample,
                data.level,
                data.trustParent,
                data.injectApps,
              ].join("-")}
              ref={form}
              onSubmit={(e) => {
                e.preventDefault();
                const formData = new FormData(e.currentTarget);
                if (data.enabled || data.paused) {
                  update.reset();
                  setConfirming({ kind: "replace", formData });
                  return;
                }
                update.mutate(formData);
              }}
            >
              <label>
                Collector base URL
                <BaseURL
                  name="endpoint"
                  placeholder="https://collector.example.test"
                  autoComplete="off"
                  maxLength={2048}
                />
              </label>
              <div className="policy-fields">
                <label>
                  Authentication
                  <select name="auth" defaultValue={data.auth || "bearer"}>
                    <option value="bearer">Bearer token</option>
                    <option value="basic">Basic credential</option>
                  </select>
                </label>
                <label>
                  Collector token or credential (optional)
                  <input
                    name="token"
                    type="password"
                    maxLength={4096}
                    autoComplete="new-password"
                  />
                </label>
              </div>
              <p className="hint">
                The full address and credential are hidden. Re-enter both to
                replace the settings. An empty credential removes
                authentication. Use Bearer for a token, or Basic for a Base64
                email:token credential (paste the encoded value or user:token).
              </p>
              <div className="policy-fields">
                <label>
                  Request sample (%)
                  <input
                    name="sample"
                    required
                    type="number"
                    min={0}
                    max={100}
                    defaultValue={data.enabled ? data.sample : 10}
                  />
                </label>
                <label>
                  Log level
                  <select name="level" defaultValue={data.level || "error"}>
                    <option value="error">Errors</option>
                    <option value="info">Info and errors</option>
                  </select>
                </label>
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  name="trustParent"
                  defaultChecked={data.trustParent}
                />
                Trust incoming trace IDs
              </label>
              <label className="toggle">
                <input
                  type="checkbox"
                  name="injectApps"
                  defaultChecked={data.injectApps}
                />
                Inject OpenTelemetry variables into processes
              </label>
              <label className="toggle">
                <input
                  type="checkbox"
                  name="rum"
                  defaultChecked={data.enabled ? data.rum : true}
                />
                Collect launcher browser RUM
              </label>
              <p className="hint">
                Browser RUM sends page views, web vitals, JavaScript errors and
                failed or slow launcher API requests from signed-in console
                sessions through this launcher to the same collector. It never
                collects form values, request bodies, headers, query values or
                credentials.
              </p>
              <p className="hint">
                Enable trust only when a trusted gateway controls incoming trace
                headers. Sampling applies to successful requests and health
                checks. Errors and lifecycle events bypass sampling.
              </p>
              <div className="actions">
                <button
                  disabled={
                    update.isPending || pause.isPending || probe.isPending
                  }
                >
                  {data.paused
                    ? "Replace and enable collector"
                    : data.enabled
                      ? "Replace collector"
                      : "Enable export"}
                </button>
                {(data.enabled || data.paused || data.state === "invalid") && (
                  <button
                    type="button"
                    disabled={
                      update.isPending || pause.isPending || probe.isPending
                    }
                    onClick={() => {
                      update.reset();
                      setConfirming({ kind: "disable" });
                    }}
                  >
                    Disable export and erase settings
                  </button>
                )}
              </div>
            </form>
            <ConfirmDialog
              open={Boolean(confirming)}
              fallbackFocusRef={headingRef}
              title={
                confirming?.kind === "replace"
                  ? "Replace collector settings"
                  : "Disable export and erase settings"
              }
              message={
                confirming?.kind === "replace"
                  ? "Replace the saved OpenTelemetry collector settings and discard pending events?"
                  : "Disable OpenTelemetry export and erase the saved collector settings?"
              }
              hint={
                confirming?.kind === "replace"
                  ? "Already running processes keep their startup settings until restarted."
                  : "Pending events will be discarded and the saved endpoint and credentials will be removed."
              }
              confirmLabel={
                confirming?.kind === "replace"
                  ? data.paused
                    ? "Replace and enable"
                    : "Replace collector"
                  : "Disable and erase"
              }
              pendingLabel={
                confirming?.kind === "replace" ? "Saving…" : "Disabling…"
              }
              danger
              isPending={update.isPending}
              error={confirming ? update.error : null}
              onConfirm={() => {
                if (!confirming) return;
                update.mutate(
                  confirming.kind === "replace" ? confirming.formData : null,
                  { onSuccess: () => setConfirming(null) },
                );
              }}
              onClose={() => {
                setConfirming(null);
                if (!update.isPending) update.reset();
              }}
            />
          </>
        )}
      </QueryState>
      <ConfirmDialog
        open={confirmPause}
        title="Pause OpenTelemetry export?"
        fallbackFocusRef={headingRef}
        impact={
          <p>
            Pausing cancels delivery
            {data?.host ? ` to ${data.host}` : ""} and discards all pending
            queued events. Your saved collector settings remain intact for
            resuming later, and already running processes keep their startup
            settings.
          </p>
        }
        confirmLabel="Pause export"
        isPending={pause.isPending}
        error={pause.error}
        onClose={() => {
          pause.reset();
          setConfirmPause(false);
        }}
        onConfirm={() =>
          pause.mutate("pause", {
            onSuccess: () => setConfirmPause(false),
          })
        }
      />
    </section>
  );
}
