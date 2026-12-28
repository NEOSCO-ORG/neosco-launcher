import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type Session, type Environment } from "./api";
import { useDraft } from "./drafts";
import type { LiveFilterDraft } from "./LiveTraffic";
import { navigateRoute } from "./navigation";
import { DataTable, LiveUpdateControl, QueryState } from "./shared";

type Counts = {
  allowed: number;
  detected: number;
  challenged?: number;
  blocked: number;
};
type Report = {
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
function Timeline({ report }: { report: Report }) {
  const high = Math.max(1, ...report.minutes.map(total));
  return (
    <>
      <div className="traffic-totals">
        {types.map((type) => (
          <span key={type}>
            <svg width="10" height="10" aria-hidden="true">
              <circle cx={5} cy={5} r={5} fill={colors[type]} />
            </svg>
            {type} <strong>{countOf(report.total, type)}</strong>
          </span>
        ))}
      </div>
      <svg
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
      <h3>{title}</h3>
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
export function Analytics({
  session,
  environments,
}: {
  session: Session;
  environments: Environment[];
}) {
  const [env, choose] = useState("");
  const [paused, setPaused] = useState(false);
  const liveFilter = useDraft<LiveFilterDraft>("live-filter");
  const analytics = useQuery({
    queryKey: ["analytics", session.username, env],
    queryFn: () =>
      api<Report>("traffic/analytics?environment=" + encodeURIComponent(env)),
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
    <section className="site">
      <div className="titlebar">
        <h2>Recent decisions</h2>
        <label>
          Analytics scope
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
      <LiveUpdateControl
        paused={paused}
        onToggle={() => setPaused((p) => !p)}
        onRefresh={() => refetch()}
        refreshing={isFetching}
        updatedAt={dataUpdatedAt}
      />
      <p>
        Current minute and the previous 14 minutes across this launcher.
        Detected requests were allowed through.
      </p>
      <QueryState
        isPending={analytics.isPending}
        isFetching={analytics.isFetching}
        error={analytics.error}
        data={analytics.data}
        dataUpdatedAt={dataUpdatedAt}
        refetch={analytics.refetch}
        loadingLabel="Loading analytics…"
        isEmpty={(d) => total(d.total) === 0}
        empty={<p>No traffic in this interval.</p>}
      >
        {(data) => (
          <>
            <Timeline report={data} />
            <h3>By application</h3>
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
                const role = session.global ? "admin" : session.roles[appEnv];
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
                        rule: reason,
                      })
                    }
                  />
                  <Ranking
                    title="Top WAF matches"
                    counts={data.matches}
                    onSelect={(ruleId) =>
                      openLive({
                        environment: env,
                        stage: "waf",
                        rule: ruleId,
                      })
                    }
                  />
                </div>
                <p className="hint">
                  Rankings cover your operator and administrator scopes. Select
                  any reason, rule, or application to inspect matching live
                  events or configure WAF rules.
                </p>
              </>
            )}
          </>
        )}
      </QueryState>
    </section>
  );
}
