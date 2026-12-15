import { useQuery, useMutation } from "@tanstack/react-query";
import { useRef } from "react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

type Status = {
  enabled: boolean;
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
  const key = ["telemetry", session.username];
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<Status>("telemetry", undefined, "", signal),
    refetchInterval: 10000,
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
    },
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="telemetry" tabIndex={-1}>
          OpenTelemetry
        </h2>
        <strong>{data?.state}</strong>
      </div>
      <p>
        Send metrics, traces and structured logs to an HTTPS collector every 15
        seconds. Exports include environment and application keys across this
        launcher.
      </p>
      <Feedback error={error ?? update.error} />
      {data && (
        <>
          {data.enabled && (
            <div className="release">
              <span>
                Sample {data.sample}% · Log level {data.level} ·{" "}
                {data.trustParent
                  ? "Incoming trace IDs trusted"
                  : "New trace IDs"}{" "}
                · Process injection {data.injectApps ? "on" : "off"}
              </span>
              <span>
                {data.lastAttempt
                  ? "Last attempt " +
                    new Date(data.lastAttempt * 1000).toLocaleString()
                  : "Waiting for first export"}{" "}
                · {data.dropped} events dropped at capacity
                {data.rum ? " · Launcher browser RUM on" : ""}
              </span>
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
              if (
                data.enabled &&
                !window.confirm(
                  "Replace the collector settings and discard pending events?",
                )
              )
                return;
              update.mutate(new FormData(e.currentTarget));
            }}
          >
            <label>
              Collector base URL
              <input
                type="url"
                name="endpoint"
                placeholder="https://collector.example.test"
                autoComplete="off"
                maxLength={2048}
                required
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
              The address and credential are write-only. Re-enter both to
              replace the settings. An empty credential removes authentication.
              Use Bearer for a token, or Basic for a Base64 email:token
              credential (paste the encoded value or user:token).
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
              <button disabled={update.isPending}>
                {data.enabled ? "Replace collector" : "Enable export"}
              </button>
              {(data.enabled || data.state === "invalid") && (
                <button
                  type="button"
                  disabled={update.isPending}
                  onClick={() => {
                    if (
                      window.confirm(
                        "Disable export and erase the saved collector settings?",
                      )
                    )
                      update.mutate(null);
                  }}
                >
                  Disable export
                </button>
              )}
            </div>
          </form>
        </>
      )}
    </section>
  );
}
