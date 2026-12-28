import { lazy, Suspense, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, queries, type Session, type Environment } from "./api";
import { QueryState, SectionNav, type SectionNavItem } from "./shared";
import { navigateRoute, routeURL, useLauncherRoute } from "./navigation";
import type { TrafficView } from "./WafEditor";
import type { PolicyRevisionList } from "./SecurityRulesEditor";

const SecurityRulesEditor = lazy(() =>
  import("./SecurityRulesEditor").then((m) => ({
    default: m.SecurityRulesEditor,
  })),
);
const WafEditor = lazy(() =>
  import("./WafEditor").then((m) => ({ default: m.WafEditor })),
);
const ErrorPages = lazy(() =>
  import("./ErrorPages").then((m) => ({ default: m.ErrorPages })),
);
const Analytics = lazy(() =>
  import("./Analytics").then((m) => ({ default: m.Analytics })),
);
const LiveTraffic = lazy(() =>
  import("./LiveTraffic").then((m) => ({ default: m.LiveTraffic })),
);
const Blocklist = lazy(() =>
  import("./Blocklist").then((m) => ({ default: m.Blocklist })),
);

type Scope = { environment: string; app: string };
type Props = { session: Session; environments: Environment[] };

function inspect(session: Session, scope: Scope) {
  return api<TrafficView>(
    "traffic",
    { action: "inspect", ...scope },
    session.csrf,
  );
}

function isMissingError(error: unknown) {
  return error instanceof ApiError && error.code === "missing";
}

export function Traffic({ session, environments }: Props) {
  const route = useLauncherRoute();
  const allowed = environments.filter(
    (e) => session.global || session.roles[e.key] === "admin",
  );
  const manage = allowed.length > 0 || session.global;
  const tabs = manage
    ? ["rules", "waf", "pages", "analytics", "live", "bans"]
    : ["analytics", "live"];
  const tab = tabs.includes(route.sub) ? route.sub : manage ? "rules" : "live";
  const show = (next: string) =>
    navigateRoute({ section: "SecOps", sub: next });
  const rules = tab === "rules";
  const wafTab = tab === "waf";
  const policyTab = rules || wafTab;
  const missingEnvironment =
    !!route.scopeEnv && !allowed.some((e) => e.key === route.scopeEnv);
  const scopeEnvironment =
    route.scopeEnv || (session.global ? "" : (allowed[0]?.key ?? ""));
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
  const scopeKey = `${scope.environment}/${scope.app}`;
  const [missingPagesScope, setMissingPagesScope] = useState("");
  const traffic = useQuery({
    queryKey: ["traffic", session.username, scope.environment],
    queryFn: () =>
      inspect(session, { environment: scope.environment, app: "" }),
    enabled: !missingEnvironment && (policyTab || tab === "pages"),
    refetchOnWindowFocus: false,
  });
  const target = useQuery({
    queryKey: ["traffic", session.username, scope.environment, scope.app],
    queryFn: () => inspect(session, scope),
    enabled: policyTab && !!scope.app && !missingEnvironment,
    refetchOnWindowFocus: false,
  });

  const data = traffic.data;
  const missingAppFromTraffic =
    !!scope.app &&
    ((!!data && !data.routes.some((r) => r.app === scope.app)) ||
      (policyTab && isMissingError(target.error)) ||
      (tab === "pages" && missingPagesScope === scopeKey));
  const revisionParams = new URLSearchParams();
  if (scope.environment) revisionParams.set("environment", scope.environment);
  if (scope.app) revisionParams.set("app", scope.app);
  const revisionsRoute = revisionParams.toString()
    ? "traffic/revisions?" + revisionParams.toString()
    : "traffic/revisions";
  const historyQuery = useQuery({
    queryKey: [
      "traffic-revisions",
      session.username,
      scope.environment,
      scope.app,
    ],
    queryFn: () => api<PolicyRevisionList>(revisionsRoute),
    enabled: rules && !missingEnvironment && !missingAppFromTraffic,
    refetchOnWindowFocus: false,
    // SecurityRulesEditor is lazy-loaded under Suspense, so PolicyHistory may
    // not have read data/isPending yet when the parallel revisions request
    // settles. Track the rendered fields explicitly so Traffic re-renders.
    notifyOnChangeProps: [
      "data",
      "error",
      "isPending",
      "isFetching",
      "dataUpdatedAt",
    ],
  });
  const missingApp =
    missingAppFromTraffic ||
    (!!scope.app && rules && isMissingError(historyQuery.error));
  const activeQuery = policyTab && scope.app ? target : traffic;
  const selectedEnvironment = allowed.find((e) => e.key === scope.environment);
  const sectionNavItems: SectionNavItem[] = [
    ...(manage
      ? [
          {
            key: "rules",
            label: "Security rules",
            href: routeURL({ ...route, section: "SecOps", sub: "rules" }),
            current: rules,
            onSelect: () => show("rules"),
          },
          {
            key: "waf",
            label: "WAF",
            href: routeURL({ ...route, section: "SecOps", sub: "waf" }),
            current: wafTab,
            onSelect: () => show("waf"),
          },
          {
            key: "pages",
            label: "Error pages",
            href: routeURL({ ...route, section: "SecOps", sub: "pages" }),
            current: tab === "pages",
            onSelect: () => show("pages"),
          },
        ]
      : []),
    {
      key: "analytics",
      label: "Analytics",
      href: routeURL({ ...route, section: "SecOps", sub: "analytics" }),
      current: tab === "analytics",
      onSelect: () => show("analytics"),
    },
    {
      key: "live",
      label: "Live traffic",
      href: routeURL({ ...route, section: "SecOps", sub: "live" }),
      current: tab === "live",
      onSelect: () => show("live"),
    },
    ...(manage
      ? [
          {
            key: "bans",
            label: "Blocklist",
            href: routeURL({ ...route, section: "SecOps", sub: "bans" }),
            current: tab === "bans",
            onSelect: () => show("bans"),
          },
        ]
      : []),
  ];
  return (
    <>
      <h1>SecOps</h1>
      <p>
        Protect public applications and inspect incoming traffic. These rules do
        not affect console access.
      </p>
      <SectionNav label="SecOps sections" items={sectionNavItems} />
      {tab === "analytics" ? (
        <Suspense fallback={<p role="status">Loading analytics…</p>}>
          <Analytics session={session} environments={environments} />
        </Suspense>
      ) : tab === "bans" ? (
        <Suspense fallback={<p role="status">Loading blocklist…</p>}>
          <Blocklist session={session} environments={environments} />
        </Suspense>
      ) : tab === "live" ? (
        <Suspense fallback={<p role="status">Loading live traffic…</p>}>
          <LiveTraffic session={session} environments={environments} />
        </Suspense>
      ) : missingEnvironment || missingApp ? (
        <section className="site">
          <p role="alert">
            This policy scope no longer exists or is outside your access.
          </p>
          <button
            onClick={() => {
              setMissingPagesScope("");
              select({
                environment: missingEnvironment ? "" : scope.environment,
                app: "",
              });
            }}
          >
            {missingEnvironment
              ? "Return to available policies"
              : "View environment policy"}
          </button>
        </section>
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
                  {!data && scope.app && (
                    <option value={scope.app}>
                      {selectedEnvironment?.apps?.find(
                        (a) => a.key === scope.app,
                      )?.displayName || scope.app}
                    </option>
                  )}
                  {data?.routes
                    .filter((r) => r.app)
                    .map((r) => (
                      <option key={r.app} value={r.app}>
                        {selectedEnvironment?.apps?.find((a) => a.key === r.app)
                          ?.displayName || r.app}
                      </option>
                    ))}
                </select>
              </label>
            )}
          </div>
          {tab === "pages" ? (
            <Suspense fallback={<p role="status">Loading error pages…</p>}>
              <ErrorPages
                key={scope.environment + "/" + scope.app}
                session={session}
                scope={scope}
                onMissingScope={() => setMissingPagesScope(scopeKey)}
              />
            </Suspense>
          ) : (
            <QueryState
              isPending={activeQuery.isPending}
              isFetching={activeQuery.isFetching}
              error={activeQuery.error}
              data={activeQuery.data}
              dataUpdatedAt={activeQuery.dataUpdatedAt}
              refetch={activeQuery.refetch}
              loadingLabel={
                wafTab ? "Loading WAF rules…" : "Loading security rules…"
              }
            >
              {(current) =>
                wafTab ? (
                  <Suspense fallback={<p role="status">Loading WAF editor…</p>}>
                    <WafEditor
                      key={"waf-" + scope.environment + "/" + scope.app}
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
                  </Suspense>
                ) : (
                  <Suspense
                    fallback={<p role="status">Loading security rules…</p>}
                  >
                    <SecurityRulesEditor
                      key={scope.environment + "/" + scope.app}
                      session={session}
                      scope={scope}
                      current={current}
                      historyQuery={historyQuery}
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
                  </Suspense>
                )
              }
            </QueryState>
          )}
        </>
      )}
    </>
  );
}
