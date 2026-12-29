import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Environment, type Session } from "./api";
import { useDraft } from "./drafts";
import { useSSEStream, type SSEMessage, type SSEStreamStatus } from "./events";
import { useLauncherContext } from "./LauncherContext";
import { navigateRoute, useLauncherRoute } from "./navigation";
import { Feedback, FilteredEmptyState, LiveUpdateControl } from "./shared";
import type { WafTriageDraft } from "./WafEditor";

export type Acknowledgment = {
  environment: string;
  app: string;
  rule: string;
  path: string;
  actor: string;
  acknowledgedAt: number;
  note?: string;
};

export type LiveFilterDraft = {
  environment?: string;
  app?: string;
  action?: string;
  stage?: string;
  rule?: string;
  client?: string;
  ack?: string;
  group?: { rule: string; path: string };
  since?: number;
};
type Entry = {
  id: number;
  at: number;
  environment: string;
  app: string;
  action: string;
  method?: string;
  path?: string;
  host?: string;
  status?: number;
  country?: string;
  stage?: string;
  source?: string;
  reason: string;
  client?: string;
  address?: string;
  matches?: { id: string; score: number; target?: string; action?: string }[];
  exceptions?: string[];
  score?: number;
  threshold?: number;
  bodyInspection?: string;
  acknowledged?: Acknowledgment;
};
type Batch = {
  reset: boolean;
  events: Entry[];
  counts: Record<string, number>;
};
type Buffer = {
  reset: boolean;
  events: Entry[];
  counts: Record<string, number> | null;
};

const curatedDescriptions: Record<string, string> = {
  "script-element":
    "Detects HTML script tags that can execute injected scripts.",
  "sql-union": "Detects SQL UNION SELECT injection patterns.",
  "parent-directory":
    "Detects parent directory path traversal sequences (../).",
  "active-uri": "Detects javascript: active URI schemes.",
  "body-truncated":
    "Request body exceeded the WAF inspection limit; only the leading prefix was scanned.",
  "decompressed-overflow":
    "Decompressed request body exceeded the WAF inspection limit.",
  "missing-content-type":
    "Request included a body without a Content-Type header; body was inspected defensively.",
  "malformed-content-type":
    "Request included a malformed Content-Type header; body was inspected defensively.",
  "unsupported-encoding":
    "Request used an unsupported, stacked, or corrupt Content-Encoding.",
};

const bodyInspectionBadges: Record<
  string,
  { label: string; className: string }
> = {
  truncated: { label: "Body truncated", className: "body-badge-warn" },
  "decompressed-overflow": {
    label: "Decompressed overflow",
    className: "body-badge-warn",
  },
  "skipped-binary": {
    label: "Skipped binary",
    className: "body-badge-neutral",
  },
};

const emptyBuffer = (): Buffer => ({ reset: false, events: [], counts: null });

const statusLabels: Record<SSEStreamStatus, string> = {
  connecting: "Connecting",
  connected: "Connected",
  reconnecting: "Reconnecting",
  offline: "Offline",
  unauthorized: "Session expired",
};

const MAX_TIMESTAMP_CACHE_SIZE = 4000;
const ackRuleCache = new WeakMap<Entry, string>();
const timestampCache = new Map<number, string>();

function eventAckRule(row: Entry): string {
  const cached = ackRuleCache.get(row);
  if (cached !== undefined) {
    return cached;
  }
  let rule: string;
  if (row.matches && row.matches.length === 1) {
    rule = row.matches[0].id;
  } else if (row.matches && row.matches.length > 1) {
    rule = row.matches
      .map((m) => m.id)
      .sort()
      .join(",");
  } else {
    rule = row.reason ?? "";
  }
  ackRuleCache.set(row, rule);
  return rule;
}

function formatTimestamp(ts: number): string {
  const cached = timestampCache.get(ts);
  if (cached !== undefined) {
    return cached;
  }
  if (timestampCache.size >= MAX_TIMESTAMP_CACHE_SIZE) {
    timestampCache.clear();
  }
  const formatted = new Date(ts).toLocaleString();
  timestampCache.set(ts, formatted);
  return formatted;
}

type AckActionInput = {
  action: "acknowledge" | "clear";
  environment: string;
  app: string;
  rule: string;
  path: string;
};

type VisibleEvent = {
  row: Entry;
  ruleKey: string;
  ack: Acknowledgment | undefined;
};

export type SampleHandoff = { method: string; path: string };

function TestRequest({ row }: { row: Entry }) {
  const sample = useDraft<SampleHandoff>(
    "test-request",
    row.environment,
    row.app,
  );
  return (
    <button
      type="button"
      onClick={() => {
        sample.write({
          method: row.method || "GET",
          path: (row.path || "/").split(/[?#]/, 1)[0],
        });
        navigateRoute({
          section: "SecOps",
          sub: "rules",
          scopeEnv: row.environment,
          scopeApp: row.app,
        });
      }}
    >
      Test request
    </button>
  );
}

const LiveTrafficEventList = memo(function LiveTrafficEventList({
  items,
  session,
  ackPending,
  onAckAction,
  onStageWafExclusion,
}: {
  items: VisibleEvent[];
  session: Session;
  ackPending: boolean;
  onAckAction: (input: AckActionInput) => void;
  onStageWafExclusion: (row: Entry, ruleId: string) => void;
}) {
  return (
    <>
      {items.map(({ row, ruleKey, ack }) => {
        const envRole = session.global
          ? "admin"
          : session.roles[row.environment];
        const canAck =
          !!ruleKey &&
          (envRole === "operator" || envRole === "admin") &&
          (row.action !== "allowed" || !!ack);
        const canEditWaf = envRole === "admin" && row.stage === "waf";
        const rowPath = row.path || "/";
        const bodyBadge = row.bodyInspection
          ? bodyInspectionBadges[row.bodyInspection]
          : undefined;
        return (
          <article className="release traffic-event" key={row.id}>
            <div className="event-header">
              <span className="decision-label" data-action={row.action}>
                {row.action}
              </span>
              <strong>
                {row.environment}/{row.app}
              </strong>
              <code>
                {row.method} {rowPath}
              </code>
              {row.status ? (
                <span>HTTP {row.status}</span>
              ) : ["allowed", "detected"].includes(row.action) ? (
                <span>Allowed through</span>
              ) : null}
              {Number.isFinite(new Date(row.at).getTime()) && (
                <time dateTime={new Date(row.at).toISOString()}>
                  {formatTimestamp(row.at)}
                </time>
              )}
            </div>
            <div className="event-badges">
              {row.stage &&
                !(row.reason ?? "")
                  .toLowerCase()
                  .startsWith(row.stage.toLowerCase()) && (
                  <strong>{row.stage.toUpperCase()}</strong>
                )}
              {row.reason && row.reason !== "allowed" && (
                <span>{row.reason}</span>
              )}
              {!!row.matches?.length && (
                <>
                  <span>
                    Score {row.score} · Threshold {row.threshold}
                  </span>
                  <span>
                    {row.matches.map((m) => m.id + " +" + m.score).join(", ")}
                  </span>
                </>
              )}
              {bodyBadge && (
                <span className={bodyBadge.className}>{bodyBadge.label}</span>
              )}
              {ack && (
                <span className="ack-badge">
                  Acknowledged by {ack.actor} ·{" "}
                  {formatTimestamp(ack.acknowledgedAt)}
                </span>
              )}
            </div>
            <details>
              <summary>
                {row.address ?? row.client ?? "Unknown peer"}
                {row.country ? " · " + row.country : ""} · Request details
              </summary>
              {row.host && <p>Host · {row.host}</p>}
              {row.source && (
                <p>
                  Policy source · {row.source === "*" ? "Global" : row.source}
                </p>
              )}
              {row.matches?.map((m) => (
                <p key={m.id}>
                  {[m.id, m.target, m.action, curatedDescriptions[m.id]]
                    .filter(Boolean)
                    .join(" · ")}
                </p>
              ))}
              {!!row.exceptions?.length && (
                <p>WAF exceptions · {row.exceptions.join(", ")}</p>
              )}
              {ack?.note && <p>Review note · {ack.note}</p>}
            </details>
            {(canAck || envRole === "admin") && (
              <div className="event-actions">
                {envRole === "admin" && row.app && <TestRequest row={row} />}
                {canAck && (
                  <small>
                    {ack
                      ? "Reviewed group"
                      : "Includes future matches across decisions"}{" "}
                    · {row.environment}/{row.app} · {ack?.rule ?? ruleKey} ·{" "}
                    {ack?.path ?? rowPath}
                  </small>
                )}
                {canAck &&
                  (ack ? (
                    <button
                      type="button"
                      disabled={ackPending}
                      onClick={() =>
                        onAckAction({
                          action: "clear",
                          environment: row.environment,
                          app: row.app,
                          rule: ack.rule,
                          path: ack.path,
                        })
                      }
                    >
                      Clear acknowledgment · Undo group review
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={ackPending}
                      onClick={() =>
                        onAckAction({
                          action: "acknowledge",
                          environment: row.environment,
                          app: row.app,
                          rule: ruleKey,
                          path: rowPath,
                        })
                      }
                    >
                      Acknowledge group
                    </button>
                  ))}
                {canEditWaf &&
                  row.matches &&
                  row.matches.length > 0 &&
                  row.matches
                    .filter(
                      (m) =>
                        m.id !== "crs-inspection-error" &&
                        !bodyInspectionBadges[m.id] &&
                        ![
                          "missing-content-type",
                          "malformed-content-type",
                          "unsupported-encoding",
                          "body-truncated",
                        ].includes(m.id),
                    )
                    .map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => onStageWafExclusion(row, m.id)}
                      >
                        {row.matches && row.matches.length === 1
                          ? "Exclude rule on path"
                          : `Exclude ${m.id} on path`}
                      </button>
                    ))}
              </div>
            )}
          </article>
        );
      })}
    </>
  );
});

function ackMapKey(
  environment: string,
  app: string,
  rule: string,
  path: string,
): string {
  return `${environment}\0${app}\0${rule}\0${path || "/"}`;
}

function SavedReviews({
  entries,
  clear,
  pending,
}: {
  entries: Acknowledgment[];
  clear: (input: AckActionInput) => void;
  pending: boolean;
}) {
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(20);
  const query = search.trim().toLowerCase();
  const filtered = entries.filter((a) =>
    [a.environment + "/" + a.app, a.rule, a.path, a.actor].some((v) =>
      v.toLowerCase().includes(query),
    ),
  );
  return (
    <details className="saved-reviews">
      <summary>Saved acknowledgments · {entries.length}</summary>
      <p>
        All authorized applications, independent of event filters. Clear an
        acknowledgment to return matching events to review.
      </p>
      <label>
        Find an acknowledgment
        <input
          type="search"
          placeholder="Application, rule, path or reviewer"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setLimit(20);
          }}
        />
      </label>
      {filtered.length === 0 && <p>No matching acknowledgments.</p>}
      {filtered
        .slice(0, limit)
        .map(
          ({ environment, app, rule, path, actor, acknowledgedAt, note }) => (
            <div
              key={ackMapKey(environment, app, rule, path)}
              className="titlebar"
            >
              <span>
                <strong>
                  {environment}/{app} · {rule}
                </strong>{" "}
                <code>{path}</code>
                <br />
                {actor} · {formatTimestamp(acknowledgedAt)} {note}
              </span>
              <button
                type="button"
                disabled={pending}
                onClick={() =>
                  clear({ action: "clear", environment, app, rule, path })
                }
              >
                Return to review
              </button>
            </div>
          ),
        )}
      {filtered.length > limit && (
        <button type="button" onClick={() => setLimit((n) => n + 20)}>
          Show more
        </button>
      )}
    </details>
  );
}

export function LiveTraffic({
  session,
  environments,
}: {
  session: Session;
  environments: Environment[];
}) {
  const launcher = useLauncherContext();
  const route = useLauncherRoute();
  const filterHandoff = useDraft<LiveFilterDraft>("live-filter");
  const [initialFilters] = useState<LiveFilterDraft>(() => {
    const handoff = filterHandoff.read();
    if (handoff) {
      filterHandoff.clear();
    }
    return {
      environment: handoff?.environment ?? route.scopeEnv ?? "",
      app: handoff?.app ?? route.scopeApp ?? "",
      action: handoff?.action ?? "",
      stage: handoff?.stage ?? "",
      rule: handoff?.rule ?? "",
      client: handoff?.client ?? "",
      ack: handoff?.ack ?? "",
      group: handoff?.group,
      since: handoff?.since,
    };
  });

  const [rows, update] = useState<Entry[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [filter, select] = useState(initialFilters.action ?? "");
  const [envFilter, setEnvFilter] = useState(initialFilters.environment ?? "");
  const [appFilter, setAppFilter] = useState(initialFilters.app ?? "");
  const [stageFilter, setStageFilter] = useState(initialFilters.stage ?? "");
  const [ruleFilter, setRuleFilter] = useState(initialFilters.rule ?? "");
  const [clientFilter, setClientFilter] = useState(initialFilters.client ?? "");
  const [ackFilter, setAckFilter] = useState(initialFilters.ack ?? "");
  const [pathFilter, setPathFilter] = useState("");
  const [group, setGroup] = useState(initialFilters.group);
  const [since, setSince] = useState(initialFilters.since);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const pausedRef = useRef(false);
  const bufferRef = useRef<Buffer>(emptyBuffer());

  const canInspect =
    session.global ||
    Object.values(session.roles).some(
      (role) => role === "operator" || role === "admin",
    );

  const acksQuery = useQuery({
    queryKey: ["traffic-acks", session.username],
    queryFn: () => api<Acknowledgment[]>("traffic/acknowledgments"),
    enabled: canInspect,
    refetchInterval: paused ? false : 15000,
  });

  const acksMap = useMemo(() => {
    const map = new Map<string, Acknowledgment>();
    const list = Array.isArray(acksQuery.data) ? acksQuery.data : [];
    for (const a of list) {
      map.set(ackMapKey(a.environment, a.app, a.rule, a.path), a);
    }
    return map;
  }, [acksQuery.data]);

  const ackMutation = useMutation({
    mutationFn: async (input: {
      action: "acknowledge" | "clear";
      environment: string;
      app: string;
      rule: string;
      path: string;
    }) => {
      return api<Acknowledgment | undefined>(
        "traffic/acknowledgments",
        input,
        session.csrf,
      );
    },
    onSuccess: async (saved, input) => {
      await queries.cancelQueries({
        queryKey: ["traffic-acks", session.username],
      });
      void queries.invalidateQueries({
        queryKey: ["analytics", session.username],
      });
      queries.setQueryData<Acknowledgment[]>(
        ["traffic-acks", session.username],
        (prev) => {
          const list = Array.isArray(prev) ? prev : [];
          const filtered = list.filter(
            (item) =>
              ackMapKey(item.environment, item.app, item.rule, item.path) !==
              ackMapKey(input.environment, input.app, input.rule, input.path),
          );
          if (input.action === "clear" || !saved) {
            return filtered;
          }
          return [saved, ...filtered];
        },
      );
      update((previous) =>
        previous.map((row) => {
          if (
            row.environment === input.environment &&
            row.app === input.app &&
            (row.path || "/") === input.path &&
            (eventAckRule(row) === input.rule ||
              row.matches?.some((m) => m.id === input.rule))
          ) {
            return {
              ...row,
              acknowledged:
                input.action === "clear"
                  ? undefined
                  : (saved ?? row.acknowledged),
            };
          }
          return row;
        }),
      );
    },
  });

  const { mutate: mutateAck } = ackMutation;
  const onAckAction = useCallback(
    (input: AckActionInput) => {
      mutateAck(input);
    },
    [mutateAck],
  );

  const lookupAck = useCallback(
    (row: Entry, precomputedRuleKey?: string): Acknowledgment | undefined => {
      const path = row.path || "/";
      const ruleKey = precomputedRuleKey ?? eventAckRule(row);
      const exact = acksMap.get(
        ackMapKey(row.environment, row.app, ruleKey, path),
      );
      if (exact) return exact;
      if (row.matches && row.matches.length > 1) {
        for (const m of row.matches) {
          const single = acksMap.get(
            ackMapKey(row.environment, row.app, m.id, path),
          );
          if (single) return single;
        }
      }
      return acksQuery.data ? undefined : row.acknowledged;
    },
    [acksMap, acksQuery.data],
  );

  const stageWafExclusion = useCallback((row: Entry, ruleId: string) => {
    const path = row.path || "/";
    // Write to the same session draft key read by WafEditor on mount.
    // We use a direct helper via window/drafts by navigating after staging.
    setPendingTriage({
      environment: row.environment,
      app: row.app,
      rule: ruleId,
      method: row.method,
      path,
    });
  }, []);

  const [pendingTriage, setPendingTriage] = useState<{
    environment: string;
    app: string;
    rule: string;
    method?: string;
    path: string;
  } | null>(null);
  const wafTriageDraft = useDraft<WafTriageDraft>(
    "waf-triage",
    pendingTriage?.environment ?? "",
    pendingTriage?.app ?? "",
  );

  useEffect(() => {
    if (!pendingTriage) return;
    wafTriageDraft.write({
      rule: pendingTriage.rule,
      path: pendingTriage.path,
      method: pendingTriage.method,
    });
    const targetEnv = pendingTriage.environment;
    const targetApp = pendingTriage.app;
    setPendingTriage(null);
    navigateRoute({
      section: "SecOps",
      sub: "waf",
      scopeEnv: targetEnv,
      scopeApp: targetApp,
    });
  }, [pendingTriage, wafTriageDraft]);

  const flush = () => {
    const buffered = bufferRef.current;
    bufferRef.current = emptyBuffer();
    setPending(0);
    if (buffered.counts !== null) {
      setCounts(buffered.counts);
    }
    if (buffered.reset || buffered.events.length > 0) {
      update((previous) =>
        [...(buffered.reset ? [] : previous), ...buffered.events].slice(-2000),
      );
    }
  };

  const togglePause = () => {
    const next = !pausedRef.current;
    pausedRef.current = next;
    setPaused(next);
    if (!next) {
      flush();
    }
  };

  const handleMessage = useCallback((message: SSEMessage) => {
    let batch: Partial<Batch>;
    try {
      batch = JSON.parse(message.data) as Partial<Batch>;
    } catch {
      return;
    }
    const incoming = Array.isArray(batch.events) ? batch.events : [];
    if (pausedRef.current) {
      if (batch.reset) {
        bufferRef.current = {
          reset: true,
          events: incoming.slice(-2000),
          counts: batch.counts ?? {},
        };
      } else {
        bufferRef.current = {
          reset: bufferRef.current.reset,
          events: [...bufferRef.current.events, ...incoming].slice(-2000),
          counts: batch.counts ?? bufferRef.current.counts,
        };
      }
      setPending(bufferRef.current.events.length);
      return;
    }
    setCounts(batch.counts ?? {});
    update((previous) =>
      [...(batch.reset ? [] : previous), ...incoming].slice(-2000),
    );
  }, []);

  const stream = useSSEStream({
    route: "traffic/events",
    initialStatus: "connecting",
    silentCleanEnd: true,
    onMessage: handleMessage,
  });

  const appOptions = useMemo(() => {
    const set = new Set<string>();
    for (const env of environments) {
      if (envFilter && env.key !== envFilter) continue;
      for (const app of env.apps ?? []) {
        set.add(app.key);
      }
    }
    for (const row of rows) {
      if (envFilter && row.environment !== envFilter) continue;
      if (row.app) set.add(row.app);
    }
    if (appFilter) set.add(appFilter);
    return [...set].sort();
  }, [environments, rows, envFilter, appFilter]);

  const ruleQuery = ruleFilter.trim().toLowerCase();
  const clientQuery = clientFilter.trim().toLowerCase();

  const visible = useMemo<VisibleEvent[]>(() => {
    const result: VisibleEvent[] = [];
    for (let i = rows.length - 1; i >= 0 && result.length < 100; i--) {
      const row = rows[i];
      if (since && row.at < since * 1000) continue;
      if (pathFilter && !(row.path || "/").includes(pathFilter)) continue;
      if (
        group &&
        ((row.path || "/") !== group.path || eventAckRule(row) !== group.rule)
      )
        continue;
      if (filter && row.action !== filter) continue;
      if (envFilter && row.environment !== envFilter) continue;
      if (appFilter && row.app !== appFilter) continue;
      if (stageFilter && (row.stage ?? "") !== stageFilter) continue;
      if (ruleQuery) {
        const matchesRule =
          (row.reason ?? "").toLowerCase().includes(ruleQuery) ||
          (row.bodyInspection?.toLowerCase().includes(ruleQuery) ?? false) ||
          (row.matches?.some((m) => m.id.toLowerCase().includes(ruleQuery)) ??
            false);
        if (!matchesRule) continue;
      }
      if (clientQuery) {
        const peer = (row.address ?? row.client ?? "").toLowerCase();
        if (!peer.includes(clientQuery)) continue;
      }
      const ruleKey = eventAckRule(row);
      const ack = lookupAck(row, ruleKey);
      if (ackFilter) {
        const isAcked = !!ack;
        if (ackFilter === "review" && (isAcked || row.action === "allowed"))
          continue;
        if (ackFilter === "acknowledged" && !isAcked) continue;
        if (ackFilter === "unacknowledged" && isAcked) continue;
      }
      result.push({ row, ruleKey, ack });
    }
    return result;
  }, [
    rows,
    filter,
    envFilter,
    appFilter,
    stageFilter,
    group,
    since,
    pathFilter,
    ruleQuery,
    clientQuery,
    ackFilter,
    lookupAck,
  ]);
  const hasSecondaryFilters = !!(
    envFilter ||
    appFilter ||
    stageFilter ||
    group ||
    since ||
    pathFilter ||
    ruleFilter ||
    clientFilter ||
    ackFilter
  );

  const clearFilters = () => {
    select("");
    setEnvFilter("");
    setAppFilter("");
    setStageFilter("");
    setRuleFilter("");
    setClientFilter("");
    setAckFilter("");
    setGroup(undefined);
    setSince(undefined);
    setPathFilter("");
  };

  const degraded =
    stream.status === "reconnecting" ||
    stream.status === "offline" ||
    stream.status === "unauthorized";
  const badgeClass =
    stream.status === "connected"
      ? "healthy"
      : stream.status === "offline" || stream.status === "unauthorized"
        ? "error"
        : "warning";
  const totalCounts = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <section className="site security-stream">
      <div className="titlebar">
        <h2>Live traffic</h2>
        <span role="status" className={badgeClass}>
          {statusLabels[stream.status]}
        </span>
      </div>
      <LiveUpdateControl
        mode="stream"
        paused={paused}
        onToggle={togglePause}
        onRefresh={flush}
        pending={pending}
      />
      <p>
        Admission decisions from the last 2,000 requests{" "}
        {launcher.isRemote ? `on ${launcher.label}` : "on this launcher"}.
        Counts cover all visible environments before filters. Client references
        rotate daily.
      </p>
      <div className="actions">
        {["", "allowed", "detected", "challenged", "blocked"].map((k) =>
          !canInspect ? (
            <span key={k}>
              {k || "All"} · {k ? (counts[k] ?? 0) : totalCounts}
            </span>
          ) : (
            <button
              key={k}
              aria-pressed={filter === k}
              onClick={() => {
                select(k);
                if (k === "allowed" && ackFilter === "review") setAckFilter("");
              }}
            >
              {k || "All"} · {k ? (counts[k] ?? 0) : totalCounts}
            </button>
          ),
        )}
      </div>
      {canInspect && (
        <div className="policy-fields live-filters" aria-label="Event filters">
          <label>
            Environment
            <select
              value={envFilter}
              onChange={(e) => {
                setEnvFilter(e.target.value);
                setAppFilter("");
              }}
            >
              <option value="">All environments</option>
              {environments
                .filter(
                  (e) =>
                    session.global ||
                    ["operator", "admin"].includes(session.roles[e.key]),
                )
                .map((env) => (
                  <option key={env.key} value={env.key}>
                    {env.name}
                  </option>
                ))}
            </select>
          </label>
          <label>
            Application
            <select
              value={appFilter}
              onChange={(e) => setAppFilter(e.target.value)}
            >
              <option value="">All applications</option>
              {appOptions.map((app) => (
                <option key={app} value={app}>
                  {app}
                </option>
              ))}
            </select>
          </label>
          <label>
            Stage
            <select
              value={stageFilter}
              onChange={(e) => setStageFilter(e.target.value)}
            >
              <option value="">All stages</option>
              <option value="bot">bot</option>
              <option value="waf">waf</option>
              <option value="address">address</option>
              <option value="method">method</option>
              <option value="path">path</option>
              <option value="country">country</option>
              <option value="rate">rate</option>
              <option value="blocklist">blocklist</option>
              <option value="exception">exception</option>
            </select>
          </label>
          <label>
            Rule ID
            <input
              type="search"
              value={ruleFilter}
              placeholder="e.g. active-uri"
              onChange={(e) => setRuleFilter(e.target.value)}
            />
          </label>
          <label>
            Request path
            <input
              type="search"
              value={pathFilter}
              placeholder="Contains /path"
              onChange={(e) => setPathFilter(e.target.value)}
            />
          </label>
          <label>
            Client or IP
            <input
              type="search"
              value={clientFilter}
              placeholder="Address or hash"
              onChange={(e) => setClientFilter(e.target.value)}
            />
          </label>
          <label>
            Acknowledgment
            <select
              value={ackFilter}
              onChange={(e) => {
                setAckFilter(e.target.value);
                if (e.target.value === "review" && filter === "allowed")
                  select("");
              }}
            >
              <option value="">All events</option>
              <option value="review">Needs review</option>
              <option value="unacknowledged">Unacknowledged</option>
              <option value="acknowledged">Acknowledged</option>
            </select>
          </label>
          {group && (
            <button type="button" onClick={() => setGroup(undefined)}>
              Exact match · {group.rule} · {group.path} ×
            </button>
          )}
          {since && (
            <button type="button" onClick={() => setSince(undefined)}>
              Since {new Date(since * 1000).toLocaleTimeString()} ×
            </button>
          )}
          {hasSecondaryFilters && (visible.length > 0 || !rows.length) && (
            <div className="live-filter-reset">
              <button type="button" onClick={clearFilters}>
                Clear filters
              </button>
            </div>
          )}
        </div>
      )}
      {canInspect && (
        <small>
          Acknowledgments cover the same rule and path in this application,
          including future matches across actions. Enforcement stays unchanged.
        </small>
      )}
      {canInspect && !!acksQuery.data?.length && (
        <SavedReviews
          entries={acksQuery.data}
          clear={onAckAction}
          pending={ackMutation.isPending}
        />
      )}
      <Feedback error={ackMutation.error} />
      {ackMutation.isSuccess && (
        <div className="event-badges review-feedback" role="status">
          <strong>
            {ackMutation.variables.action === "clear"
              ? "Acknowledgment cleared"
              : "Acknowledged"}{" "}
            · {ackMutation.variables.environment}/{ackMutation.variables.app} ·{" "}
            {ackMutation.variables.rule} · {ackMutation.variables.path}
          </strong>
          {ackMutation.variables.action === "acknowledge" && (
            <button
              type="button"
              onClick={() =>
                mutateAck({ ...ackMutation.variables, action: "clear" })
              }
            >
              Undo acknowledgment
            </button>
          )}
        </div>
      )}
      {acksQuery.error && (
        <div className="error query-error" role="alert">
          <div>
            <strong>Failed to load acknowledgments</strong>
            <p>{acksQuery.error.message}</p>
          </div>
          <button
            type="button"
            disabled={acksQuery.isFetching}
            onClick={() => void acksQuery.refetch()}
          >
            {acksQuery.isFetching ? "Retrying…" : "Retry"}
          </button>
        </div>
      )}
      {degraded && (
        <div
          className={
            "connection-banner " +
            (stream.status === "reconnecting" ? "warning" : "error")
          }
          role={stream.status === "reconnecting" ? "status" : "alert"}
        >
          <strong>
            {stream.status === "unauthorized"
              ? "Session expired"
              : stream.status === "offline"
                ? "Offline"
                : "Reconnecting"}
          </strong>
          <span>
            {launcher.label} ·{" "}
            {stream.status === "unauthorized"
              ? "Sign in again or retry to restore live traffic updates. Displayed events may be stale."
              : stream.status === "offline"
                ? "Live traffic stream is offline. Displayed events may be stale."
                : `Live traffic stream interrupted. Retrying in ${Math.round(stream.backoffMs / 1000)}s. Displayed events may be stale.`}
            {stream.lastConnectedAt
              ? " Last live update " +
                new Date(stream.lastConnectedAt).toLocaleTimeString() +
                "."
              : ""}
          </span>
          <button type="button" onClick={stream.reconnect}>
            Reconnect
          </button>
        </div>
      )}
      {stream.status === "connecting" && visible.length === 0 ? (
        <p className="query-status" role="status" aria-busy="true">
          Connecting to live traffic stream…
        </p>
      ) : visible.length === 0 && (!degraded || rows.length > 0) ? (
        !canInspect && totalCounts > 0 ? (
          <p>
            Viewers see aggregate totals only ({totalCounts} admission{" "}
            {totalCounts === 1 ? "event" : "events"} recorded in the current
            window). Operator or administrator access is required to inspect
            individual events.
          </p>
        ) : (
          <FilteredEmptyState
            totalCount={rows.length}
            hasActiveFilter={filter !== "" || hasSecondaryFilters}
            emptyMessage="No admission events recorded yet."
            filteredMessage={
              filter && !hasSecondaryFilters
                ? `No ${filter} events in the current window. ${rows.length} ${rows.length === 1 ? "event is" : "events are"} hidden by the active filter.`
                : `No matching events in the current window. ${rows.length} ${rows.length === 1 ? "event is" : "events are"} hidden by the active filters.`
            }
            clearLabel={hasSecondaryFilters ? "Clear filters" : "Clear filter"}
            onClear={clearFilters}
          />
        )
      ) : visible.length > 0 ? (
        <p>
          Showing {visible.length} matching{" "}
          {visible.length === 1 ? "event" : "events"}
          {visible.length === 100 ? " (latest 100)" : ""}.
        </p>
      ) : null}
      <LiveTrafficEventList
        items={visible}
        session={session}
        ackPending={ackMutation.isPending}
        onAckAction={onAckAction}
        onStageWafExclusion={stageWafExclusion}
      />
    </section>
  );
}
