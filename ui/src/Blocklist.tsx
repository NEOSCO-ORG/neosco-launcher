import { useMemo, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, queries, type Environment, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import {
  Feedback,
  FilteredEmptyState,
  LiveUpdateControl,
  QueryState,
  RowActionButton,
  usePolledQuery,
} from "./shared";

type Ban = {
  id: string;
  environment: string;
  app: string;
  address: string;
  expires: number;
  level: number;
  source?: "auto" | "manual";
  ruleId?: string;
  score?: number;
  reason?: string;
  actor?: string;
};

type FlushTarget = {
  environment: string;
  app: string;
  ruleId: string;
  summary: string;
};

export function Blocklist({
  session,
  environments = [],
}: {
  session: Session;
  environments?: Environment[];
}) {
  const queryKey = ["bans", session.username];
  const bans = usePolledQuery({
    queryKey,
    queryFn: () => api<Ban[]>("traffic/bans"),
    intervalMs: 10000,
  });

  const adminEnvs = useMemo(
    () =>
      environments.filter(
        (e) => session.global || session.roles[e.key] === "admin",
      ),
    [environments, session.global, session.roles],
  );

  // Filters
  const [envFilter, setEnvFilter] = useState("");
  const [appFilter, setAppFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [ruleFilter, setRuleFilter] = useState("");

  // Selection and dialogs
  const [selected, setSelected] = useState<string[]>([]);
  const [unbanning, setUnbanning] = useState<Ban | null>(null);
  const [confirmBulk, setConfirmBulk] = useState(false);
  const [flushing, setFlushing] = useState<FlushTarget | null>(null);
  const [statusMessage, setStatusMessage] = useState("");

  // Manual ban form
  const [manualEnv, setManualEnv] = useState(() => adminEnvs[0]?.key ?? "");
  const [manualApp, setManualApp] = useState(
    () => adminEnvs[0]?.apps?.[0]?.key ?? "",
  );
  const [manualAddress, setManualAddress] = useState("");
  const [manualMinutes, setManualMinutes] = useState("30");
  const [manualReason, setManualReason] = useState("");

  const activeEnvForManual = manualEnv || adminEnvs[0]?.key || "";
  const manualEnvObj = adminEnvs.find((e) => e.key === activeEnvForManual);
  const manualApps = manualEnvObj?.apps ?? [];
  const activeAppForManual =
    manualApp &&
    (manualApps.length === 0 || manualApps.some((a) => a.key === manualApp))
      ? manualApp
      : (manualApps[0]?.key ?? "");

  const remove = useMutation({
    mutationFn: (id: string) => api("traffic/bans", { id }, session.csrf),
    onSuccess: (_res, id) => {
      setSelected((prev) => prev.filter((item) => item !== id));
      setStatusMessage("Ban removed.");
    },
    onSettled: () => queries.invalidateQueries({ queryKey }),
  });

  const bulkRemove = useMutation({
    mutationFn: (ids: string[]) =>
      api<{ removed: number }>(
        "traffic/bans",
        { action: "bulk_unban", ids },
        session.csrf,
      ),
    onSuccess: (res) => {
      setSelected([]);
      setConfirmBulk(false);
      setStatusMessage(
        `Removed ${res.removed} ${res.removed === 1 ? "ban" : "bans"}.`,
      );
    },
    onSettled: () => queries.invalidateQueries({ queryKey }),
  });

  const flushBans = useMutation({
    mutationFn: (target: FlushTarget) =>
      api<{ removed: number }>(
        "traffic/bans",
        {
          action: "flush",
          ...(target.environment ? { environment: target.environment } : {}),
          ...(target.app ? { app: target.app } : {}),
          ...(target.ruleId ? { ruleId: target.ruleId } : {}),
        },
        session.csrf,
      ),
    onSuccess: (res) => {
      setSelected([]);
      setFlushing(null);
      setStatusMessage(
        `Flushed ${res.removed} ${res.removed === 1 ? "ban" : "bans"}.`,
      );
    },
    onSettled: () => queries.invalidateQueries({ queryKey }),
  });

  const createManual = useMutation({
    mutationFn: (payload: {
      environment: string;
      app: string;
      address: string;
      minutes: number;
      reason: string;
    }) => api<Ban>("traffic/bans", { action: "ban", ...payload }, session.csrf),
    onSuccess: (created) => {
      setManualAddress("");
      setManualReason("");
      setStatusMessage(
        `Manual ban added for ${created.address} on ${created.environment}/${created.app}.`,
      );
    },
    onSettled: () => queries.invalidateQueries({ queryKey }),
  });

  const envOptions = useMemo(() => {
    const keys = new Set<string>();
    for (const e of adminEnvs) keys.add(e.key);
    for (const b of bans.data ?? []) keys.add(b.environment);
    return Array.from(keys).sort();
  }, [adminEnvs, bans.data]);

  const appOptions = useMemo(() => {
    const keys = new Set<string>();
    for (const e of adminEnvs) {
      if (envFilter && e.key !== envFilter) continue;
      for (const a of e.apps ?? []) keys.add(a.key);
    }
    for (const b of bans.data ?? []) {
      if (envFilter && b.environment !== envFilter) continue;
      keys.add(b.app);
    }
    return Array.from(keys).sort();
  }, [adminEnvs, bans.data, envFilter]);

  const filtered = useMemo(() => {
    const list = bans.data ?? [];
    const ruleQuery = ruleFilter.trim().toLowerCase();
    return list.filter((b) => {
      if (envFilter && b.environment !== envFilter) return false;
      if (appFilter && b.app !== appFilter) return false;
      const src = b.source ?? "auto";
      if (sourceFilter && src !== sourceFilter) return false;
      if (ruleQuery && !(b.ruleId ?? "").toLowerCase().includes(ruleQuery)) {
        return false;
      }
      return true;
    });
  }, [bans.data, envFilter, appFilter, sourceFilter, ruleFilter]);

  const visibleSelected = useMemo(() => {
    const visibleIds = new Set(filtered.map((b) => b.id));
    return selected.filter((id) => visibleIds.has(id));
  }, [filtered, selected]);

  const canFlush = Boolean(
    envFilter || (envFilter && appFilter) || ruleFilter.trim(),
  );

  function buildFlushTarget(): FlushTarget | null {
    const trimmedRule = ruleFilter.trim();
    const effectiveApp = envFilter ? appFilter : "";
    if (!envFilter && !trimmedRule) return null;
    const parts: string[] = [];
    if (envFilter) {
      parts.push(effectiveApp ? `${envFilter}/${effectiveApp}` : envFilter);
    }
    if (trimmedRule) {
      parts.push(`rule "${trimmedRule}"`);
    }
    return {
      environment: envFilter,
      app: effectiveApp,
      ruleId: trimmedRule,
      summary: parts.join(" · "),
    };
  }

  const busy =
    remove.isPending ||
    bulkRemove.isPending ||
    flushBans.isPending ||
    createManual.isPending;

  return (
    <section className="site">
      <h2>Temporary bans</h2>
      <LiveUpdateControl {...bans.liveControlProps} />
      <p>
        Each ban applies to one application. Automatic bans enforce only while
        WAF mode is set to Block; manual bans enforce regardless of WAF mode.
        Removing a ban resets the escalation level.
      </p>

      <details className="release">
        <summary>
          <strong>Add manual temporary ban</strong>
        </summary>
        <form
          className="policy-fields"
          onSubmit={(e) => {
            e.preventDefault();
            createManual.reset();
            setStatusMessage("");
            createManual.mutate({
              environment: activeEnvForManual,
              app: activeAppForManual,
              address: manualAddress.trim(),
              minutes: Number(manualMinutes),
              reason: manualReason.trim(),
            });
          }}
        >
          <label>
            Environment
            {adminEnvs.length > 0 ? (
              <select
                value={activeEnvForManual}
                onChange={(e) => {
                  const nextEnv = e.target.value;
                  setManualEnv(nextEnv);
                  const found = adminEnvs.find((env) => env.key === nextEnv);
                  setManualApp(found?.apps?.[0]?.key ?? "");
                }}
                required
              >
                {adminEnvs.map((e) => (
                  <option key={e.key} value={e.key}>
                    {e.name || e.key}
                  </option>
                ))}
              </select>
            ) : (
              <input
                value={manualEnv}
                onChange={(e) => setManualEnv(e.target.value)}
                placeholder="production"
                required
              />
            )}
          </label>
          <label>
            Application
            {manualApps.length > 0 ? (
              <select
                value={activeAppForManual}
                onChange={(e) => setManualApp(e.target.value)}
                required
              >
                {manualApps.map((a) => (
                  <option key={a.key} value={a.key}>
                    {a.displayName || a.key}
                  </option>
                ))}
              </select>
            ) : (
              <input
                value={manualApp}
                onChange={(e) => setManualApp(e.target.value)}
                placeholder="api"
                required
              />
            )}
          </label>
          <label>
            IP address
            <input
              value={manualAddress}
              onChange={(e) => setManualAddress(e.target.value)}
              placeholder="192.0.2.10"
              required
            />
          </label>
          <label>
            Duration (minutes)
            <input
              type="number"
              min={1}
              max={1440}
              value={manualMinutes}
              onChange={(e) => setManualMinutes(e.target.value)}
              required
            />
          </label>
          <label>
            Reason
            <input
              value={manualReason}
              onChange={(e) => setManualReason(e.target.value)}
              placeholder="Active abuse incident"
              maxLength={256}
              required
            />
          </label>
          <div className="actions">
            <button type="submit" className="primary" disabled={busy}>
              {createManual.isPending ? "Adding ban…" : "Add manual ban"}
            </button>
          </div>
          <Feedback error={createManual.error} />
        </form>
      </details>

      <div className="policy-fields">
        <label>
          Filter environment
          <select
            value={envFilter}
            onChange={(e) => {
              setEnvFilter(e.target.value);
              setAppFilter("");
            }}
          >
            <option value="">All environments</option>
            {envOptions.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </select>
        </label>
        <label>
          Filter application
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
          Filter source
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
          >
            <option value="">All sources</option>
            <option value="auto">Automatic</option>
            <option value="manual">Manual</option>
          </select>
        </label>
        <label>
          Filter rule ID
          <input
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            placeholder="e.g. script-element"
          />
        </label>
      </div>

      <div className="actions">
        <button
          type="button"
          disabled={busy || visibleSelected.length === 0}
          onClick={() => {
            bulkRemove.reset();
            setConfirmBulk(true);
          }}
        >
          Unban selected ({visibleSelected.length})
        </button>
        <button
          type="button"
          disabled={busy || !canFlush}
          onClick={() => {
            flushBans.reset();
            const target = buildFlushTarget();
            if (target) setFlushing(target);
          }}
        >
          Flush matching scope/rule
        </button>
        {filtered.length > 0 && (
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              if (visibleSelected.length === filtered.length) {
                setSelected([]);
              } else {
                setSelected(filtered.map((b) => b.id));
              }
            }}
          >
            {visibleSelected.length === filtered.length
              ? "Clear selection"
              : "Select all visible"}
          </button>
        )}
      </div>

      {statusMessage && <p role="status">{statusMessage}</p>}
      <Feedback error={remove.error ?? bulkRemove.error ?? flushBans.error} />

      <QueryState
        isPending={bans.isPending}
        isFetching={bans.isFetching}
        error={bans.error}
        data={bans.data}
        dataUpdatedAt={bans.dataUpdatedAt}
        refetch={bans.refetch}
        loadingLabel="Loading temporary bans…"
        empty={<p>No active bans.</p>}
      >
        {(data) =>
          filtered.length === 0 ? (
            <FilteredEmptyState
              totalCount={data.length}
              hasActiveFilter={Boolean(
                envFilter || appFilter || sourceFilter || ruleFilter.trim(),
              )}
              emptyMessage="No active bans."
              filteredMessage="No bans match the current filters."
              clearLabel="Clear filters"
              onClear={() => {
                setEnvFilter("");
                setAppFilter("");
                setSourceFilter("");
                setRuleFilter("");
              }}
            />
          ) : (
            filtered.map((b) => {
              const source = b.source ?? "auto";
              const isChecked = selected.includes(b.id);
              const metaParts = [
                `Source: ${source}`,
                ...(b.ruleId ? [`Rule: ${b.ruleId}`] : []),
                ...(b.score ? [`Score: ${b.score}`] : []),
                ...(b.actor ? [`Actor: ${b.actor}`] : []),
                `Level ${b.level}`,
                `Expires ${new Date(b.expires * 1000).toLocaleString()}`,
              ];
              return (
                <article className="release" key={b.id}>
                  <label className="toggle">
                    <input
                      type="checkbox"
                      checked={isChecked}
                      aria-label={`Select ${b.address} on ${b.environment}/${b.app}`}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelected((prev) =>
                            prev.includes(b.id) ? prev : [...prev, b.id],
                          );
                        } else {
                          setSelected((prev) =>
                            prev.filter((item) => item !== b.id),
                          );
                        }
                      }}
                    />
                    <strong>
                      {b.environment}/{b.app} · {b.address}
                    </strong>
                  </label>
                  <span>{metaParts.join(" · ")}</span>
                  {b.reason && <small>Reason: {b.reason}</small>}
                  <RowActionButton
                    context={`${b.address} on ${b.environment}/${b.app}`}
                    disabled={busy}
                    onClick={() => {
                      remove.reset();
                      setUnbanning(b);
                    }}
                  >
                    Unban
                  </RowActionButton>
                </article>
              );
            })
          )
        }
      </QueryState>

      <ConfirmDialog
        open={Boolean(unbanning)}
        title={unbanning ? `Unban ${unbanning.address}` : ""}
        ariaLabel="Unban address"
        message={
          unbanning
            ? `Unban ${unbanning.address} on ${unbanning.environment}/${unbanning.app}?`
            : ""
        }
        hint="Removing the temporary ban resets the escalation level. Address and path restrictions still apply."
        confirmLabel="Unban address"
        pendingLabel="Unbanning…"
        danger
        isPending={remove.isPending}
        error={unbanning ? remove.error : null}
        onConfirm={() => {
          if (!unbanning) return;
          remove.mutate(unbanning.id, {
            onSuccess: () => setUnbanning(null),
          });
        }}
        onClose={() => {
          setUnbanning(null);
          if (!remove.isPending) remove.reset();
        }}
      />

      <ConfirmDialog
        open={confirmBulk}
        title={`Unban ${visibleSelected.length} selected ${visibleSelected.length === 1 ? "address" : "addresses"}`}
        ariaLabel="Bulk unban addresses"
        message={`Remove ${visibleSelected.length} selected temporary ${visibleSelected.length === 1 ? "ban" : "bans"}?`}
        hint="Removing temporary bans resets their escalation levels."
        confirmLabel="Unban selected"
        pendingLabel="Unbanning…"
        danger
        isPending={bulkRemove.isPending}
        error={confirmBulk ? bulkRemove.error : null}
        onConfirm={() => {
          bulkRemove.mutate(visibleSelected);
        }}
        onClose={() => {
          setConfirmBulk(false);
          if (!bulkRemove.isPending) bulkRemove.reset();
        }}
      />

      <ConfirmDialog
        open={Boolean(flushing)}
        title="Flush temporary bans"
        ariaLabel="Flush temporary bans"
        message={
          flushing ? `Flush all active bans matching ${flushing.summary}?` : ""
        }
        hint="This removes matching active bans in your admin scope and resets their escalation levels."
        confirmLabel="Flush bans"
        pendingLabel="Flushing…"
        danger
        isPending={flushBans.isPending}
        error={flushing ? flushBans.error : null}
        onConfirm={() => {
          if (!flushing) return;
          flushBans.mutate(flushing);
        }}
        onClose={() => {
          setFlushing(null);
          if (!flushBans.isPending) flushBans.reset();
        }}
      />
    </section>
  );
}
