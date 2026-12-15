import { Analytics } from "./Analytics";
import { ErrorPages } from "./ErrorPages";
import { Blocklist } from "./Blocklist";
import { LiveTraffic } from "./LiveTraffic";
import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { queries, api, type Session, type Environment } from "./api";
import { Feedback } from "./shared";
import { navigateRoute, useLauncherRoute } from "./navigation";

type Scope = { environment: string; app: string };
type Route = Scope & { alias: string; domain: string; port: number };
const fields = {
  stages: [
    "Evaluation order",
    "First rejection wins. A rate check consumes quota even if a later stage denies the request. Proxy, size, concurrency and ban checks stay fixed.",
  ],
  alwaysAllow: [
    "Global address exceptions",
    "Bypass temporary bans and all six editable stages on every application. Enter only trusted IPs or CIDRs, one per line. Application authentication and maintenance still apply.",
  ],
  waf: [
    "WAF mode",
    "Detect records matches without blocking requests. Block rejects scores at or above the threshold.",
  ],
  banAfter: [
    "Automatic ban threshold",
    "Zero disables bans. Set a count of WAF blocks from one address in one minute to ban it on this application only.",
  ],
  banMinutes: [
    "Initial ban minutes",
    "From 1 to 1,440 minutes. Repeat bans within a day increase in duration.",
  ],
  threshold: [
    "WAF threshold",
    "Combined score from 1 to 100. Each rule contributes once.",
  ],
  rules: [
    "Custom WAF rules",
    "One name:score:expression per line. Use a short lowercase key and a regular expression.",
  ],
  exclude: [
    "WAF exclusions",
    "Exact application paths, one per line. Other access checks still apply.",
  ],
  trusted: [
    "Trusted proxies",
    "Addresses or CIDRs. Only these peers can supply X-Forwarded-For.",
  ],
  requireProxy: [
    "Require a trusted proxy",
    "Direct connections and missing forwarding headers are rejected.",
  ],
  allow: [
    "Allowed addresses",
    "One IP or CIDR per line. Leave empty to accept all addresses except those denied.",
  ],
  deny: [
    "Denied addresses",
    "One IP or CIDR per line. Denials take precedence.",
  ],
  allowCountries: [
    "Allowed countries",
    "One uppercase two-letter country code per line. A nonempty list also denies unmapped addresses when local data is loaded.",
  ],
  denyCountries: [
    "Denied countries",
    "One uppercase two-letter country code per line. Denials take priority.",
  ],
  allowedPaths: [
    "Allowed paths",
    "If set, every request must match one entry. Use prefix:/assets/, GET glob:/files/* or POST regex:^/submit$. Denied paths take priority.",
  ],
  methods: [
    "Allowed methods",
    "One uppercase method per line. An empty list permits all methods.",
  ],
  paths: [
    "Denied paths",
    "One rule per line, relative to the app root. Use prefix:/private, glob:/*.tmp or DELETE regex:^/draft$.",
  ],
  maintenanceBypass: [
    "Scheduled maintenance exceptions",
    "One IP or CIDR per line. Manual holds and other security policies still apply.",
  ],
  manageCors: [
    "Manage CORS",
    "Use the launcher origin list and remove upstream CORS permissions. Leave disabled to use the application policy.",
  ],
  origins: [
    "Allowed browser origins",
    "One exact HTTP or HTTPS origin per line. Include a nonstandard port if needed. Wildcards and paths are rejected.",
  ],
  browserHeaders: [
    "Browser protection headers",
    "Prevent framing and suppress referrer information.",
  ],
  headerBytes: [
    "Maximum header bytes",
    "256 to 32,768 bytes including the host.",
  ],
  readSeconds: [
    "Body read timeout",
    "From 1 to 3,600 seconds. This limit applies to reading request bodies.",
  ],
  inFlight: [
    "Concurrent requests per application",
    "Zero disables the limit. Each application counts its own active requests.",
  ],
  pathLimits: [
    "Path rate limits",
    "One count and path per line, for example 10 /login. The longest matching path applies per address and application, alongside the overall limit.",
  ],
  perMinute: [
    "Requests per minute",
    "Per client address across this scope. Zero disables the limit.",
  ],
  urlBytes: [
    "Maximum URL bytes",
    "128 to 32,768 bytes including the query string.",
  ],
  bodyBytes: [
    "Maximum body bytes",
    "Zero disables the limit. A positive limit requires a known body length.",
  ],
};
type Key = keyof typeof fields;
type Value = string | string[] | number | boolean;
type View = {
  settings: Partial<Record<Key, Value>>;
  inherited: Record<Key, Value>;
  effective: Record<Key, Value>;
  revision: string;
  invalid: boolean;
  warning: string;
  decision: string;
  matchedLimit?: string;
  country: {
    networks: number;
    failed: boolean;
    updatedAt?: number;
    error?: string;
  };
  countryMatch?: string;
  routes: Route[];
};
type Props = { session: Session; environments: Environment[] };
function inspect(session: Session, scope: Scope) {
  return api<View>("traffic", { action: "inspect", ...scope }, session.csrf);
}
function display(v: Value) {
  return Array.isArray(v)
    ? v.join(", ") || "No entries"
    : typeof v === "boolean"
      ? v
        ? "Enabled"
        : "Disabled"
      : v.toLocaleString();
}

function Editor({
  session,
  scope,
  current,
  update,
}: {
  session: Session;
  scope: Scope;
  current: View;
  update: (view: View) => void;
}) {
  const [enabled, set] = useState<Partial<Record<Key, boolean>>>(() =>
    Object.fromEntries(Object.keys(current.settings).map((key) => [key, true])),
  );
  const [draft, stage] = useState<{
    settings: View["settings"];
    sample: Record<string, string>;
    view: View;
  }>();
  const [saved, mark] = useState(false);
  const reload = useMutation({
    mutationFn: () => api("traffic/countries", {}, session.csrf),
    onSuccess: async () => {
      stage(undefined);
      await queries.invalidateQueries({ queryKey: ["traffic"] });
    },
  });
  const edit = useMutation({
    mutationFn: async (form: FormData | null) => {
      if (!form && draft) {
        const result = await api<View>(
          "traffic",
          {
            action: "save",
            ...scope,
            settings: draft.settings,
            revision: current.revision,
          },
          session.csrf,
        );
        stage(undefined);
        update(result);
        mark(true);
        return;
      }
      if (!form) return;
      const settings: View["settings"] = {};
      for (const key of Object.keys(fields) as Key[]) {
        if (!enabled[key]) continue;
        const raw = String(form.get(key) ?? "").trim();
        const initial = current.effective[key];
        settings[key] = Array.isArray(initial)
          ? raw
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean)
          : typeof initial === "number"
            ? Number(raw)
            : typeof initial === "string"
              ? raw
              : form.has(key);
      }
      const sample = Object.fromEntries(
        ["method", "path", "address", "forwarded"].map((key) => [
          key,
          String(form.get(key) ?? "").trim(),
        ]),
      );
      const view = await api<View>(
        "traffic",
        {
          action: "preview",
          ...scope,
          settings,
          revision: current.revision,
          sample,
        },
        session.csrf,
      );
      stage({ settings, sample, view });
    },
  });
  return (
    <form
      className="site"
      onChange={() => {
        mark(false);
        stage(undefined);
      }}
      onSubmit={(e) => {
        e.preventDefault();
        edit.mutate(new FormData(e.currentTarget));
      }}
    >
      <h2>Security rules</h2>
      <p>
        Only checked settings override the parent policy. Clear a checkbox to
        restore inheritance.
      </p>
      <div className="release">
        <strong>Local country data</strong>
        <span>
          {current.country.networks
            ? current.country.networks.toLocaleString() +
              (current.country.networks === 1
                ? " network loaded."
                : " networks loaded.") +
              (current.country.updatedAt
                ? " Updated " +
                  new Date(current.country.updatedAt * 1000).toLocaleString() +
                  "."
                : "")
            : "No networks loaded. Country checks are skipped until data is downloaded."}
        </span>
        {current.country.failed && (
          <p role="alert">
            {current.country.error || "Could not update country data."}{" "}
            {current.country.networks
              ? "The previous data remains active."
              : "Country checks are skipped until the next successful download."}
          </p>
        )}
        <small>
          Powered by{" "}
          <a href="https://www.ipdeny.com" target="_blank" rel="noreferrer">
            IPDeny.com
          </a>{" "}
          IP database. Data downloads automatically and refreshes daily; no
          client address leaves the launcher.
        </small>
        {session.global && (
          <div>
            <button
              type="button"
              disabled={reload.isPending || edit.isPending}
              onClick={() => reload.mutate()}
            >
              {reload.isPending
                ? "Refreshing country data…"
                : "Refresh country data"}
            </button>
          </div>
        )}
        <Feedback error={reload.error} />
      </div>
      {current.invalid && <p role="alert">{current.warning}</p>}
      <fieldset disabled={edit.isPending} className="policy-fields">
        {(Object.keys(fields) as Key[])
          .filter(
            (key) =>
              !scope.environment ||
              !["trusted", "requireProxy", "alwaysAllow"].includes(key),
          )
          .map((key) => {
            const [title, hint] = fields[key];
            const value = current.effective[key];
            return (
              <div className="release" key={key}>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={!!enabled[key]}
                    onChange={(e) =>
                      set({ ...enabled, [key]: e.target.checked })
                    }
                  />
                  {title}
                </label>
                <span>Inherited · {display(current.inherited[key])}</span>
                {key in current.settings && (
                  <strong>Active · {display(value)}</strong>
                )}
                {enabled[key] && (
                  <>
                    {key === "stages" && Array.isArray(value) ? (
                      <StageOrder
                        initial={value}
                        onChange={() => {
                          stage(undefined);
                          mark(false);
                        }}
                      />
                    ) : Array.isArray(value) ? (
                      <textarea
                        name={key}
                        aria-label={title + " override"}
                        rows={2}
                        defaultValue={value.join("\n")}
                      />
                    ) : typeof value === "string" ? (
                      <select
                        name={key}
                        aria-label={title + " override"}
                        defaultValue={value}
                      >
                        <option value="detect">Detect</option>
                        <option value="block">Block</option>
                        <option value="off">Off</option>
                      </select>
                    ) : typeof value === "boolean" ? (
                      <label className="toggle">
                        <input
                          name={key}
                          type="checkbox"
                          defaultChecked={value}
                        />
                        Enabled
                      </label>
                    ) : (
                      <input
                        aria-label={title + " override"}
                        name={key}
                        type="number"
                        defaultValue={value}
                        min={key === "urlBytes" ? 128 : 0}
                        required
                      />
                    )}
                    <p className="hint">{hint}</p>
                  </>
                )}
              </div>
            );
          })}
      </fieldset>
      <h2>Try a request</h2>
      <p>
        Check admission at this scope without contacting an app or consuming
        rate limits. Child overrides can change the result.
      </p>
      <fieldset className="policy-fields" disabled={edit.isPending}>
        <label>
          Peer IP
          <input name="address" defaultValue="192.0.2.10" required />
        </label>
        <label>
          Forwarded addresses
          <input name="forwarded" placeholder="Optional" />
        </label>
        <label>
          Request method
          <input
            name="method"
            defaultValue="GET"
            pattern="[A-Z]{1,20}"
            required
          />
        </label>
        <label>
          Application path
          <input name="path" defaultValue="/" pattern="/.*" required />
        </label>
      </fieldset>
      <button type="submit" disabled={edit.isPending}>
        Preview rules
      </button>
      <Feedback error={edit.error} />
      {saved && <p role="status">Policy saved</p>}
      {draft && (
        <section className="release">
          <strong role="status">Sample decision · {draft.view.decision}</strong>
          {draft.view.countryMatch && <span>{draft.view.countryMatch}</span>}
          {draft.view.matchedLimit && (
            <span>Path limit · {draft.view.matchedLimit}</span>
          )}
          {draft.view.warning && <p role="alert">{draft.view.warning}</p>}
          <strong>Routes in scope</strong>
          {draft.view.routes.filter((r) => r.app).length === 0 && (
            <span>No applications yet</span>
          )}
          {draft.view.routes
            .filter((r) => r.app)
            .map((r) => (
              <span key={r.environment + "/" + r.app}>
                {r.environment}/{r.app} · {r.alias} {r.domain}{" "}
                {r.port ? " · port " + r.port : ""}
              </span>
            ))}
          <details>
            <summary>Proposed effective settings</summary>
            {Object.entries(draft.view.effective).map(([k, v]) => (
              <p key={k}>
                {fields[k as Key][0]} · {display(v)}
              </p>
            ))}
          </details>
          <button
            type="button"
            className="primary"
            disabled={edit.isPending}
            onClick={() => edit.mutate(null)}
          >
            Apply policy
          </button>
        </section>
      )}
    </form>
  );
}
export function Traffic({ session, environments }: Props) {
  const route = useLauncherRoute();
  const allowed = environments.filter(
    (e) => session.global || session.roles[e.key] === "admin",
  );
  const manage = allowed.length > 0 || session.global;
  const tabs = manage
    ? ["rules", "pages", "analytics", "live", "bans"]
    : ["analytics", "live"];
  const tab = tabs.includes(route.sub) ? route.sub : manage ? "rules" : "live";
  const show = (next: string) =>
    navigateRoute({ section: "SecOps", sub: next });
  const rules = tab === "rules";
  const scopeEnvironment =
    route.scopeEnv === ""
      ? session.global
        ? ""
        : (allowed[0]?.key ?? "")
      : allowed.some((e) => e.key === route.scopeEnv)
        ? route.scopeEnv
        : session.global
          ? ""
          : (allowed[0]?.key ?? "");
  const scope: Scope = {
    environment: scopeEnvironment,
    app: scopeEnvironment ? route.scopeApp : "",
  };
  const select = (next: Scope) =>
    navigateRoute({
      section: "SecOps",
      scopeEnv: next.environment,
      scopeApp: next.environment ? next.app : "",
    });
  const { data, error } = useQuery({
    queryKey: ["traffic", session.username, scope.environment],
    queryFn: () =>
      inspect(session, { environment: scope.environment, app: "" }),
    enabled: rules || tab === "pages",
    refetchOnWindowFocus: false,
  });
  const target = useQuery({
    queryKey: ["traffic", session.username, scope.environment, scope.app],
    queryFn: () => inspect(session, scope),
    enabled: rules && !!scope.app,
    refetchOnWindowFocus: false,
  });

  const current = scope.app ? target.data : data;
  return (
    <>
      <h1>SecOps</h1>
      <p>
        Control access to public applications. Local administration stays
        available.
      </p>
      <div className="actions">
        {manage && (
          <button aria-pressed={rules} onClick={() => show("rules")}>
            Security rules
          </button>
        )}
        {manage && (
          <button aria-pressed={tab === "pages"} onClick={() => show("pages")}>
            Error pages
          </button>
        )}
        <button
          aria-pressed={tab === "analytics"}
          onClick={() => show("analytics")}
        >
          Analytics
        </button>
        <button aria-pressed={tab === "live"} onClick={() => show("live")}>
          Live traffic
        </button>
        {manage && (
          <button aria-pressed={tab === "bans"} onClick={() => show("bans")}>
            Blocklist
          </button>
        )}
      </div>
      {tab === "analytics" ? (
        <Analytics session={session} environments={environments} />
      ) : tab === "bans" ? (
        <Blocklist session={session} />
      ) : tab === "live" ? (
        <LiveTraffic />
      ) : (
        <>
          <div className="policy-fields">
            <label>
              Policy scope
              <select
                value={scope.environment}
                onChange={(e) => {
                  select({ environment: e.target.value, app: "" });
                }}
              >
                {session.global && <option value="">Global</option>}
                {allowed.map((e) => (
                  <option key={e.key} value={e.key}>
                    {e.name}
                  </option>
                ))}
              </select>
            </label>
            {scope.environment && (
              <label>
                Application scope
                <select
                  value={scope.app}
                  onChange={(e) => {
                    select({ ...scope, app: e.target.value });
                  }}
                >
                  <option value="">All applications</option>
                  {data?.routes
                    .filter((r) => r.app)
                    .map((r) => (
                      <option key={r.app}>{r.app}</option>
                    ))}
                </select>
              </label>
            )}
          </div>
          <Feedback error={error ?? target.error} />
          {tab === "pages" ? (
            <ErrorPages
              key={scope.environment + "/" + scope.app}
              session={session}
              scope={scope}
            />
          ) : (
            current && (
              <Editor
                key={scope.environment + "/" + scope.app}
                session={session}
                scope={scope}
                current={current}
                update={(view) =>
                  queries.setQueryData(
                    [
                      "traffic",
                      session.username,
                      scope.environment,
                      ...(scope.app ? [scope.app] : []),
                    ],
                    view,
                  )
                }
              />
            )
          )}
        </>
      )}
    </>
  );
}

function StageOrder({
  initial,
  onChange,
}: {
  initial: string[];
  onChange: () => void;
}) {
  const [order, change] = useState(initial);
  function move(index: number, delta: number) {
    const next = [...order];
    next.splice(index + delta, 0, ...next.splice(index, 1));
    change(next);
    onChange();
  }
  return (
    <>
      <input name="stages" type="hidden" value={order.join("\n")} />
      <ol className="stages">
        {order.map((name, i) => (
          <li key={name}>
            <span>
              {i + 1}. {name}
            </span>
            <button
              type="button"
              disabled={i === 0}
              aria-label={"Move " + name + " up"}
              onClick={() => move(i, -1)}
            >
              ↑
            </button>
            <button
              type="button"
              disabled={i === order.length - 1}
              aria-label={"Move " + name + " down"}
              onClick={() => move(i, 1)}
            >
              ↓
            </button>
          </li>
        ))}
      </ol>
    </>
  );
}
