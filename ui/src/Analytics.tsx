import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type Session, type Environment } from "./api";
import { useDraft } from "./drafts";
import type { LiveFilterDraft } from "./LiveTraffic";
import { navigateRoute, useLauncherRoute } from "./navigation";
import { JumpTo, DataTable, LiveUpdateControl, QueryState } from "./shared";

type Counts = {
  allowed: number;
  detected: number;
  challenged?: number;
  blocked: number;
};
type ReviewGroup = {
  environment: string;
  app: string;
  action: string;
  path: string;
  description?: string;
  rule: string;
  count: number;
  last: number;
};
type Report = {
  review?: { groups: ReviewGroup[]; total: number; events: number };
  start: number;
  minutes: Counts[];
  total: Counts;
  apps: Record<string, Counts>;
  matches: Record<string, number>;
  reasons: Record<string, number>;
};
const challengedCount = (row: Counts) => row.challenged ?? 0;
const total = (row: Counts) =>
  row.allowed + row.detected + challengedCount(row) + row.blocked;
const minute = (start: number, i: number) =>
  new Date((start + 60 * i) * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
const types = ["allowed", "detected", "challenged", "blocked"] as const;
type CountType = (typeof types)[number];
const countOf = (row: Counts, type: CountType) =>
  type === "challenged" ? challengedCount(row) : row[type];
const colors: Record<CountType, string> = {
  allowed: "var(--chart-allowed)",
  detected: "var(--chart-detected)",
  challenged: "var(--chart-challenged)",
  blocked: "var(--chart-blocked)",
};
function Timeline({
  report,
  overview,
  inspect,
}: {
  report: Report;
  overview: boolean;
  inspect?: (type: CountType) => void;
}) {
  const high = Math.max(1, ...report.minutes.map(total));
  return (
    <>
      <div className={overview ? "decision-counts" : "traffic-totals"}>
        {types.map((type) => (
          <span key={type}>
            <svg width="10" height="10" aria-hidden="true">
              <circle cx={5} cy={5} r={5} fill={colors[type]} />
            </svg>
            {type}{" "}
            <strong>{countOf(report.total, type).toLocaleString()}</strong>
            {inspect && countOf(report.total, type) > 0 && (
              <button
                type="button"
                aria-label={"Inspect " + type + " requests"}
                onClick={() => inspect(type)}
              >
                →
              </button>
            )}
          </span>
        ))}
      </div>
      <div className="decision-plot">
        <div className="decision-scale" aria-hidden="true">
          <span>{high.toLocaleString()}</span>
          <span>0</span>
        </div>
        <svg
          preserveAspectRatio="none"
          role="img"
          aria-label="Admission decisions per minute"
          viewBox="0 0 600 120"
          className="traffic-bars"
        >
          {[0, 60, 119].map((y) => (
            <line key={y} x1="0" x2="600" y1={y} y2={y} stroke="var(--line)" />
          ))}
          {report.minutes.map((row, i) => {
            const scale = 114 / high;
            const challenged = challengedCount(row);
            const above: Record<CountType, number> = {
              allowed: row.allowed,
              detected: row.allowed + row.detected,
              challenged: row.allowed + row.detected + challenged,
              blocked: total(row),
            };
            return (
              <g key={i}>
                <title>
                  {minute(report.start, i)} · {row.allowed} allowed ·{" "}
                  {row.detected} detected · {challenged} challenged ·{" "}
                  {row.blocked} blocked
                </title>
                {types.map((type) => (
                  <rect
                    key={type}
                    x={i * 40 + 6}
                    y={119 - above[type] * scale}
                    width={28}
                    height={countOf(row, type) * scale}
                    fill={colors[type]}
                  />
                ))}
              </g>
            );
          })}
        </svg>
        <div className="traffic-time">
          {[0, 7, 14].map((i) => (
            <span key={i}>{minute(report.start, i)}</span>
          ))}
        </div>
      </div>
      <details>
        <summary>Minute counts</summary>
        <Breakdown
          title="Minute"
          rows={report.minutes.map((row, i) => [minute(report.start, i), row])}
        />
      </details>
    </>
  );
}
function Breakdown({
  title,
  rows,
  renderLabel,
}: {
  title: string;
  rows: [string, Counts][];
  renderLabel?: (label: string) => ReactNode;
}) {
  return (
    <DataTable
      summary
      regionLabel={`${title} counts`}
      caption={`${title} counts`}
      rows={rows}
      rowKey={([label]) => label}
      columns={[
        {
          header: title,
          rowHeader: true,
          render: ([label]) => (renderLabel ? renderLabel(label) : label),
        },
        { header: "Allowed", render: ([, row]) => row.allowed },
        { header: "Detected", render: ([, row]) => row.detected },
        { header: "Challenged", render: ([, row]) => challengedCount(row) },
        { header: "Blocked", render: ([, row]) => row.blocked },
        { header: "Total", render: ([, row]) => total(row) },
      ]}
    />
  );
}
function Ranking({
  title,
  counts,
  onSelect,
}: {
  title: string;
  counts: Record<string, number>;
  onSelect?: (name: string) => void;
}) {
  const rows = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10);
  return (
    <div className="release">
      <h3
        id={title === "Top rule matches" ? "analytics-rules" : undefined}
        tabIndex={-1}
      >
        {title}
      </h3>
      {rows.length === 0 ? (
        <span>No matches in this interval.</span>
      ) : (
        rows.map(([name, n]) => (
          <div className="traffic-rank" key={name}>
            {onSelect ? (
              <button
                type="button"
                className="link-button"
                onClick={() => onSelect(name)}
              >
                {name}
              </button>
            ) : (
              <span>{name}</span>
            )}
            <strong>{n}</strong>
          </div>
        ))
      )}
    </div>
  );
}
function ReviewQueue({
  report,
  env,
  openLive,
}: {
  report: Report;
  env: string;
  openLive: (f: LiveFilterDraft) => void;
}) {
  const queue = report.review;
  return (
    <section className="review-queue">
      <div className="titlebar">
        <h3>Needs review</h3>
        <button
          type="button"
          onClick={() =>
            openLive({ environment: env, ack: "review", since: report.start })
          }
        >
          Review all events
        </button>
      </div>
      {!queue ? (
        <p>
          Grouped review is unavailable on this launcher. Open Live traffic to
          inspect recent decisions.
        </p>
      ) : queue.total === 0 ? (
        <p>
          No unacknowledged detections, challenges or blocks in the available
          events.
        </p>
      ) : (
        <>
          <p>
            {queue.events.toLocaleString()} unacknowledged{" "}
            {queue.events === 1 ? "event" : "events"} · Showing{" "}
            {queue.groups.length} of {queue.total}{" "}
            {queue.total === 1 ? "group" : "groups"} by volume, then most recent
          </p>
          <div className="review-list">
            {queue.groups.map((g) => (
              <button
                type="button"
                className="review-group"
                key={JSON.stringify([
                  g.environment,
                  g.app,
                  g.action,
                  g.rule,
                  g.path,
                ])}
                onClick={() =>
                  openLive({
                    environment: g.environment,
                    app: g.app,
                    action: g.action,
                    ack: "review",
                    since: report.start,
                    group: { rule: g.rule, path: g.path },
                  })
                }
              >
                <span className="decision-label" data-action={g.action}>
                  {g.action}
                </span>
                <span>
                  <strong>
                    {g.environment}/{g.app}
                  </strong>
                  <code>{g.path}</code>
                </span>
                <span>
                  {g.description && <strong>{g.description}</strong>}
                  {g.rule.split(",").map((rule, index) => (
                    <span key={index} className="review-id">
                      {rule}
                    </span>
                  ))}
                </span>
                <span>
                  <strong>
                    {g.count.toLocaleString()}{" "}
                    {g.count === 1 ? "event" : "events"}
                  </strong>
                  <small>Last {new Date(g.last).toLocaleTimeString()}</small>
                </span>
                <span aria-hidden="true">→</span>
              </button>
            ))}
          </div>
        </>
      )}
      <details>
        <summary>Review scope and acknowledgments</summary>
        <small>
          Only the latest 2,000 requests on this launcher are available for
          investigation. Groups use your operator and administrator permissions.
          Acknowledging a rule and path affects future matches across actions in
          the same application.
        </small>
      </details>
    </section>
  );
}
export function Analytics({
  session,
  environments,
  overview,
}: {
  overview: boolean;
  session: Session;
  environments: Environment[];
}) {
  const { scopeEnv: env } = useLauncherRoute();
  const choose = (scopeEnv: string) =>
    navigateRoute({ scopeEnv, scopeApp: "" });
  const [paused, setPaused] = useState(false);
  const liveFilter = useDraft<LiveFilterDraft>("live-filter");
  const analytics = useQuery({
    queryKey: ["analytics", session.username, env, overview],
    queryFn: () =>
      api<Report>(
        "traffic/analytics?environment=" +
          encodeURIComponent(env) +
          (overview ? "&review=1" : ""),
      ),
    refetchInterval: paused ? false : 5000,
  });
  const { dataUpdatedAt, isFetching, refetch } = analytics;
  const details =
    session.global ||
    (env
      ? ["operator", "admin"].includes(session.roles[env])
      : Object.values(session.roles).some((r) => r !== "viewer"));

  const openLive = (filter: LiveFilterDraft) => {
    liveFilter.write(filter);
    navigateRoute({
      section: "SecOps",
      sub: "live",
      scopeEnv: filter.environment ?? "",
      scopeApp: filter.app ?? "",
    });
  };

  const openWaf = (scopeEnv: string, scopeApp: string) => {
    navigateRoute({
      section: "SecOps",
      sub: "waf",
      scopeEnv,
      scopeApp,
    });
  };

  return (
    <section className="site security-analytics">
      <div className="titlebar">
        <h2>{overview ? "Traffic overview" : "Recent decisions"}</h2>
        <label>
          {overview ? "Overview scope" : "Analytics scope"}
          <select value={env} onChange={(e) => choose(e.target.value)}>
            <option value="">All visible environments</option>
            {environments.map((item) => (
              <option key={item.key} value={item.key}>
                {item.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      {!overview && (
        <>
          <p>
            Explore volumes by application and rule. Overview groups events that
            still need review.
          </p>
          {analytics.data && total(analytics.data.total) > 0 && (
            <JumpTo
              sections={
                details
                  ? {
                      "analytics-apps": "By application",
                      "analytics-rules": "Top rules",
                    }
                  : { "analytics-apps": "By application" }
              }
            />
          )}
        </>
      )}
      <LiveUpdateControl
        paused={paused}
        onToggle={() => setPaused((p) => !p)}
        onRefresh={() => refetch()}
        refreshing={isFetching}
        updatedAt={dataUpdatedAt}
      />
      <p>
        {analytics.data && (
          <strong>
            {total(analytics.data.total).toLocaleString()} requests ·{" "}
          </strong>
        )}
        Last 15 minutes, including the current minute. Detected requests were
        allowed through.
      </p>
      <QueryState
        isPending={analytics.isPending}
        isFetching={analytics.isFetching}
        error={analytics.error}
        data={analytics.data}
        dataUpdatedAt={dataUpdatedAt}
        refetch={analytics.refetch}
        loadingLabel="Loading analytics…"
        isEmpty={(d) => !overview && total(d.total) === 0}
        empty={<p>No traffic in this interval.</p>}
      >
        {(data) => (
          <>
            {total(data.total) > 0 ? (
              <Timeline
                report={data}
                overview={overview}
                inspect={
                  overview &&
                  details &&
                  (env ||
                    session.global ||
                    !Object.values(session.roles).includes("viewer"))
                    ? (action) =>
                        openLive({
                          environment: env,
                          action,
                          since: data.start,
                        })
                    : undefined
                }
              />
            ) : (
              <div className="release">
                <strong>No traffic in this interval.</strong>
                <span>
                  Send a request to a public application in this scope to see
                  its admission decision. Console activity is excluded.
                </span>
              </div>
            )}
            {overview ? (
              details ? (
                <ReviewQueue report={data} env={env} openLive={openLive} />
              ) : (
                <p>
                  Viewer access includes aggregate traffic only. Open Analytics
                  for application totals.
                </p>
              )
            ) : (
              <>
                <h3 id="analytics-apps" tabIndex={-1}>
                  By application
                </h3>
                <Breakdown
                  title="Application"
                  rows={Object.entries(data.apps).sort(
                    (a, b) =>
                      b[1].blocked - a[1].blocked ||
                      challengedCount(b[1]) - challengedCount(a[1]) ||
                      total(b[1]) - total(a[1]),
                  )}
                  renderLabel={(label) => {
                    const slash = label.indexOf("/");
                    if (slash < 0) return label;
                    const appEnv = label.slice(0, slash);
                    const appKey = label.slice(slash + 1);
                    const role = session.global
                      ? "admin"
                      : session.roles[appEnv];
                    const canLive = role === "operator" || role === "admin";
                    const canWaf = role === "admin";
                    return (
                      <div className="app-links">
                        <span>{label}</span>
                        {canLive && (
                          <button
                            type="button"
                            className="link-button"
                            aria-label={`Live traffic for ${label}`}
                            onClick={() =>
                              openLive({ environment: appEnv, app: appKey })
                            }
                          >
                            Live
                          </button>
                        )}
                        {canWaf && (
                          <button
                            type="button"
                            className="link-button"
                            aria-label={`WAF rules for ${label}`}
                            onClick={() => openWaf(appEnv, appKey)}
                          >
                            WAF
                          </button>
                        )}
                      </div>
                    );
                  }}
                />
                {details && (
                  <>
                    <div className="policy-fields">
                      <Ranking
                        title="Top blocking reasons"
                        counts={data.reasons}
                        onSelect={(reason) =>
                          openLive({
                            environment: env,
                            action: "blocked",
                            since: data.start,
                            rule: reason,
                          })
                        }
                      />
                      <Ranking
                        title="Top rule matches"
                        counts={data.matches}
                        onSelect={(ruleId) =>
                          openLive({
                            environment: env,
                            rule: ruleId,
                            since: data.start,
                          })
                        }
                      />
                    </div>
                    <p className="hint">
                      Rankings cover your operator and administrator scopes.
                      Select any reason, rule, or application to inspect
                      matching live events or configure WAF rules.
                    </p>
                  </>
                )}
              </>
            )}
          </>
        )}
      </QueryState>
    </section>
  );
}
