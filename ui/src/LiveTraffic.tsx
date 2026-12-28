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
    rule = row.reason;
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
        const canAck = envRole === "operator" || envRole === "admin";
        const canEditWaf = envRole === "admin";
        const rowPath = row.path || "/";
        const bodyBadge = row.bodyInspection
          ? bodyInspectionBadges[row.bodyInspection]
          : undefined;
        return (
          <article className="release" key={row.id}>
            <div className="event-header">
              <strong>
                {row.environment}/{row.app} · {row.action}
                {row.status ? ` · HTTP ${row.status}` : ""}
                {row.path ? ` · ${row.path}` : ""}
              </strong>
              <div className="event-badges">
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
            </div>
            {(row.method || row.path || row.host) && (
              <span>
                {[[row.method, row.path].filter(Boolean).join(" "), row.host]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            )}
            <span>
              {formatTimestamp(row.at)} ·{" "}
              {row.address ?? row.client ?? "Unknown peer"}
              {row.country ? ` · ${row.country}` : ""}
            </span>
            {row.stage && (
              <span>
                Stage · {row.stage} ·{" "}
                {row.source === "*" ? "Global" : row.source}
              </span>
            )}
            {row.matches ? (
              <>
                <span>
                  {row.reason} · Score {row.score} of {row.threshold} ·{" "}
                  {row.matches
                    .map((m) => {
                      const details = [m.target, m.action].filter(Boolean);
                      return (
                        m.id +
                        " +" +
                        m.score +
                        (details.length ? " (" + details.join(", ") + ")" : "")
                      );
                    })
                    .join(", ")}
                </span>
                {row.matches.some((m) => curatedDescriptions[m.id]) && (
                  <small>
                    {row.matches
                      .filter((m) => curatedDescriptions[m.id])
                      .map((m) => `${m.id}: ${curatedDescriptions[m.id]}`)
                      .join(" ")}
                  </small>
                )}
              </>
            ) : (
              row.reason !== "allowed" && <span>{row.reason}</span>
            )}
            {row.exceptions && row.exceptions.length > 0 && (
              <span>WAF exceptions · {row.exceptions.join(", ")}</span>
            )}
            {(canAck ||
              (canEditWaf && row.matches && row.matches.length > 0)) && (
              <div className="event-actions">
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
                      Clear acknowledgment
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
                      Acknowledge
                    </button>
                  ))}
                {canEditWaf &&
                  row.matches &&
                  row.matches.length > 0 &&
                  row.matches.map((m) => (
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
  const [{ filters: initialFilters, consumedHandoff }] = useState<{
    filters: LiveFilterDraft;
    consumedHandoff: boolean;
  }>(() => {
    const handoff = filterHandoff.read();
    return {
      filters: {
        environment: handoff?.environment ?? route.scopeEnv ?? "",
        app: handoff?.app ?? route.scopeApp ?? "",
        action: handoff?.action ?? "",
        stage: handoff?.stage ?? "",
        rule: handoff?.rule ?? "",
        client: handoff?.client ?? "",
        ack: handoff?.ack ?? "",
      },
      consumedHandoff: Boolean(handoff),
    };
  });
  const clearedHandoff = useRef(false);
  useEffect(() => {
    if (consumedHandoff && !clearedHandoff.current) {
      clearedHandoff.current = true;
      filterHandoff.clear();
    }
  }, [consumedHandoff, filterHandoff]);

  const [rows, update] = useState<Entry[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [filter, select] = useState(initialFilters.action ?? "");
  const [envFilter, setEnvFilter] = useState(initialFilters.environment ?? "");
  const [appFilter, setAppFilter] = useState(initialFilters.app ?? "");
  const [stageFilter, setStageFilter] = useState(initialFilters.stage ?? "");
  const [ruleFilter, setRuleFilter] = useState(initialFilters.rule ?? "");
  const [clientFilter, setClientFilter] = useState(initialFilters.client ?? "");
  const [ackFilter, setAckFilter] = useState(initialFilters.ack ?? "");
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
    refetchOnWindowFocus: false,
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
    onSuccess: (saved, input) => {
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
      path,
    });
  }, []);

  const [pendingTriage, setPendingTriage] = useState<{
    environment: string;
    app: string;
    rule: string;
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
      if (filter && row.action !== filter) continue;
      if (envFilter && row.environment !== envFilter) continue;
      if (appFilter && row.app !== appFilter) continue;
      if (stageFilter && (row.stage ?? "") !== stageFilter) continue;
      if (ruleQuery) {
        const matchesRule =
          row.reason.toLowerCase().includes(ruleQuery) ||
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
    ruleQuery,
    clientQuery,
    ackFilter,
    lookupAck,
  ]);
  const hasSecondaryFilters = !!(
    envFilter ||
    appFilter ||
    stageFilter ||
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
    <section className="site">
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
        Viewers see totals only. Client references rotate daily.
      </p>
      <div className="actions">
        {["", "allowed", "detected", "challenged", "blocked"].map((k) => (
          <button key={k} aria-pressed={filter === k} onClick={() => select(k)}>
            {k || "All"} · {k ? (counts[k] ?? 0) : totalCounts}
          </button>
        ))}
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
              {environments.map((env) => (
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
              onChange={(e) => setAckFilter(e.target.value)}
            >
              <option value="">All events</option>
              <option value="unacknowledged">Unacknowledged</option>
              <option value="acknowledged">Acknowledged</option>
            </select>
          </label>
          {hasSecondaryFilters && (
            <div className="live-filter-reset">
              <button type="button" onClick={clearFilters}>
                Clear filters
              </button>
            </div>
          )}
        </div>
      )}
      <Feedback error={ackMutation.error} />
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
        <p>Showing the latest {visible.length} matching events.</p>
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
