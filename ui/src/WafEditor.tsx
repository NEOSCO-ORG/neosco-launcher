import { useLayoutEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { api, queries, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { useDraft } from "./drafts";
import { MethodOptions, PolicyRows, type WAFException } from "./PolicyInputs";
import { Feedback } from "./shared";

export type Scope = { environment: string; app: string };
export type Route = Scope & { alias: string; domain: string; port: number };
export type CuratedRule = {
  id: string;
  score: number;
  description: string;
  pattern: string;
};
export type WafMatch = {
  id: string;
  score: number;
  target?: string;
  action?: string;
};
export type WafTriageDraft = {
  method?: string;
  rule: string;
  path: string;
};

export type WafKey =
  | "wafProfile"
  | "wafParanoia"
  | "wafDisabledRules"
  | "waf"
  | "threshold"
  | "disabledRules"
  | "rules"
  | "exclude"
  | "banAfter"
  | "banMinutes";

export const wafKeys: WafKey[] = [
  "wafProfile",
  "wafParanoia",
  "wafDisabledRules",
  "waf",
  "threshold",
  "disabledRules",
  "rules",
  "exclude",
  "banAfter",
  "banMinutes",
];

type Value =
  | string
  | string[]
  | number
  | boolean
  | Record<string, string>
  | WAFException[];

type ManagedRule = { id: string; description: string; paranoia: number };
export type TrafficView = {
  crsVersion?: string;
  crsRules?: ManagedRule[];
  settings: Record<string, Value>;
  inherited: Record<string, Value>;
  effective: Record<string, Value>;
  curatedRules?: CuratedRule[];
  sampleMatches?: WafMatch[];
  sampleScore?: number;
  matches?: WafMatch[];
  score?: number;
  revision: string;
  invalid: boolean;
  warning: string;
  decision: string;
  matchedLimit?: string;
  countryOptions?: string[];
  country: {
    networks: number;
    failed: boolean;
    updatedAt?: number;
    error?: string;
  };
  wafBundle?: {
    version: string;
    source: string;
    rules: number;
    categories: string[];
    updatedAt?: number;
    publishedAt?: string;
    remoteUrl?: string;
    failed: boolean;
    error?: string;
  };
  wafCategories?: { id: string; name: string; description: string }[];
  countryMatch?: string;
  botOptions?: string[];
  botFeed?: {
    networks: number;
    failed: boolean;
    updatedAt?: number;
    error?: string;
  };
  botMatch?: string;
  routes: Route[];
};

const wafLabels: Record<WafKey, [string, string]> = {
  wafProfile: ["Rule set", "Choose the baseline used for inbound requests."],
  wafParanoia: [
    "Paranoia level",
    "Higher levels run more rules. Review detections before enforcing a higher level.",
  ],
  wafDisabledRules: [
    "Disabled signature IDs",
    "Disables a rule across this scope. Prefer an exact path exclusion for a single route.",
  ],
  waf: [
    "WAF mode",
    "Detect records matches without blocking requests. Block rejects scores at or above the threshold.",
  ],
  threshold: [
    "WAF threshold",
    "The request score combines the baseline and custom rules. The recommended starting threshold for CRS is 5.",
  ],
  disabledRules: [
    "Curated rule overrides",
    "Uncheck a built-in rule to disable it at this scope. Disabling a curated rule reduces protection.",
  ],
  rules: [
    "Custom WAF rules",
    "Each matching expression contributes its score once. Use unique lowercase names.",
  ],
  exclude: [
    "WAF exclusions",
    "Suppress a single rule on one exact path (rule-id:/path) or exclude an entire path (/path). Other access checks still apply.",
  ],
  banAfter: [
    "Automatic ban threshold",
    "Zero disables bans. Set a count of WAF blocks from one address in one minute to ban it on this application only.",
  ],
  banMinutes: [
    "Initial ban minutes",
    "From 1 to 1,440 minutes. Repeat bans within a day increase in duration.",
  ],
};

function display(v: Value | undefined): string {
  if (v === undefined) return "No entries";
  return Array.isArray(v)
    ? v.join(", ") || "No entries"
    : typeof v === "boolean"
      ? v
        ? "Enabled"
        : "Disabled"
      : v.toLocaleString();
}

type ExcludeRow = { rule: string; path: string };

function parseExclude(entry: string): ExcludeRow {
  if (entry.startsWith("/")) {
    return { rule: "", path: entry };
  }
  const colon = entry.indexOf(":");
  if (colon > 0) {
    return { rule: entry.slice(0, colon), path: entry.slice(colon + 1) };
  }
  return { rule: "", path: entry };
}

function encodeExclude(row: ExcludeRow): string {
  const path = row.path.trim();
  const rule = row.rule.trim();
  if (!path) return "";
  return rule ? `${rule}:${path}` : path;
}

function ExclusionBuilder({
  initial,
  ruleOptions,
  changed,
}: {
  initial: string[];
  ruleOptions: string[];
  changed: () => void;
}) {
  const [rows, setRows] = useState<ExcludeRow[]>(() =>
    initial.map(parseExclude),
  );
  const allRuleOptions = [
    ...new Set([...ruleOptions, ...rows.map((r) => r.rule).filter(Boolean)]),
  ];
  return (
    <>
      <input
        type="hidden"
        name="exclude"
        value={rows.map(encodeExclude).filter(Boolean).join("\n")}
      />
      {rows.map((row, i) => {
        const patch = (next: Partial<ExcludeRow>) => {
          setRows(rows.map((r, idx) => (idx === i ? { ...r, ...next } : r)));
          changed();
        };
        return (
          <div className="rule-row" key={i}>
            <label>
              Rule
              <select
                aria-label={`Exclusion rule ${i + 1}`}
                value={row.rule}
                onChange={(e) => patch({ rule: e.target.value })}
              >
                <option value="">All rules (whole path)</option>
                {allRuleOptions.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
            <label className="rule-value">
              Path
              <input
                aria-label={`Exclusion path ${i + 1}`}
                value={row.path}
                required
                pattern="/[^?#\\]*"
                placeholder="/editor/preview"
                onChange={(e) => patch({ path: e.target.value })}
              />
            </label>
            <button
              type="button"
              aria-label={`Remove WAF exclusion ${i + 1}`}
              onClick={() => {
                setRows(rows.filter((_, idx) => idx !== i));
                changed();
              }}
            >
              Remove
            </button>
          </div>
        );
      })}
      <button
        type="button"
        onClick={() => {
          setRows([...rows, { rule: ruleOptions[0] ?? "", path: "/" }]);
          changed();
        }}
      >
        <Plus size={14} />
        Add WAF exclusion
      </button>
    </>
  );
}

function CuratedRuleSelector({
  rules,
  initialDisabled,
  changed,
}: {
  rules: CuratedRule[];
  initialDisabled: string[];
  changed: () => void;
}) {
  const [disabled, setDisabled] = useState<string[]>(initialDisabled);
  const toggle = (id: string, active: boolean) => {
    setDisabled((prev) =>
      active ? prev.filter((item) => item !== id) : [...new Set([...prev, id])],
    );
    changed();
  };
  return (
    <div className="curated-rules">
      <input type="hidden" name="disabledRules" value={disabled.join("\n")} />
      {rules.map((rule) => {
        const isActive = !disabled.includes(rule.id);
        return (
          <div className="curated-rule-row" key={rule.id}>
            <label className="toggle">
              <input
                type="checkbox"
                checked={isActive}
                onChange={(e) => toggle(rule.id, e.target.checked)}
              />
              <code>{rule.id}</code>
              <span className="badge">+{rule.score}</span>
            </label>
            <span>{rule.description}</span>
            <small>
              Pattern: <code>{rule.pattern}</code>
            </small>
          </div>
        );
      })}
    </div>
  );
}

function ManagedCatalog({
  rules,
  level,
  disabled,
  editable,
  onChange,
}: {
  rules: ManagedRule[];
  level: number;
  disabled: string[];
  editable: boolean;
  onChange: (ids: string[]) => void;
}) {
  const [search, find] = useState("");
  const [status, filter] = useState("all");
  const [limit, more] = useState(12);
  const statusOf = (r: ManagedRule) =>
    disabled.includes(r.id)
      ? "Disabled"
      : r.paranoia > level
        ? "Higher level"
        : "Included";
  const visible = rules.filter(
    (r) =>
      (status === "all" || status === statusOf(r)) &&
      (r.id + " " + r.description)
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  return (
    <>
      <div className="titlebar" data-catalog-filter="true">
        <label>
          Find a managed rule
          <input
            id="find-managed"
            type="search"
            value={search}
            placeholder="ID or description"
            onKeyDown={(e) => {
              if (e.key === "Enter") e.preventDefault();
            }}
            onChange={(e) => {
              find(e.target.value);
              more(12);
            }}
          />
        </label>
        <label>
          Rule status
          <select
            value={status}
            onChange={(e) => {
              filter(e.target.value);
              more(12);
            }}
          >
            <option value="all">All levels</option>
            {["Included", "Higher level", "Disabled"].map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </label>
        <span>
          {visible.length} {visible.length === 1 ? "result" : "results"} ·{" "}
          {rules.filter((r) => statusOf(r) === "Included").length} included at
          PL{level}
        </span>
      </div>
      <div className="curated-rules">
        {visible.slice(0, limit).map((rule) => (
          <div className="curated-rule-row" key={rule.id}>
            <div className="titlebar">
              <strong>
                <code>{rule.id}</code> · PL{rule.paranoia} · {statusOf(rule)}
              </strong>
              {editable && (
                <button
                  type="button"
                  aria-label={
                    (disabled.includes(rule.id) ? "Enable " : "Disable ") +
                    rule.id
                  }
                  onClick={() =>
                    onChange(
                      disabled.includes(rule.id)
                        ? disabled.filter((id) => id !== rule.id)
                        : [...disabled, rule.id],
                    )
                  }
                >
                  {disabled.includes(rule.id) ? "Enable" : "Disable"}
                </button>
              )}
            </div>
            <span>{rule.description}</span>
          </div>
        ))}
        {visible.length > limit && (
          <button type="button" onClick={() => more((n) => n + 24)}>
            Show more rules
          </button>
        )}
      </div>
    </>
  );
}

export function WafEditor({
  session,
  scope,
  current,
  update,
}: {
  session: Session;
  scope: Scope;
  current: TrafficView;
  update: (view: TrafficView) => void;
}) {
  const cache = useDraft<{
    settings: Partial<Record<WafKey, Value>>;
    revision: string;
    sample: Record<string, string>;
  }>("waf-policy", scope.environment, scope.app);
  const triageDraft = useDraft<WafTriageDraft>(
    "waf-triage",
    scope.environment,
    scope.app,
  );
  const [initialState] = useState(() => {
    const savedDraft = cache.read();
    const triage = triageDraft.read();
    if (triage) {
      triageDraft.clear();
    }
    const baseSettings: Partial<Record<WafKey, Value>> = {
      ...(savedDraft?.settings ??
        Object.fromEntries(
          Object.entries(current.settings).filter(([key]) =>
            wafKeys.includes(key as WafKey),
          ),
        )),
    };
    const baseSample: Record<string, string> = {
      ...(triage ? {} : savedDraft?.sample),
    };
    let stagedNotice = "";
    if (triage && triage.rule && triage.path) {
      const entry = `${triage.rule}:${triage.path}`;
      const existing = (
        Array.isArray(baseSettings.exclude)
          ? baseSettings.exclude
          : Array.isArray(current.effective.exclude)
            ? current.effective.exclude
            : []
      ) as string[];
      baseSettings.exclude = existing.includes(entry)
        ? existing
        : [...existing, entry];
      baseSample.path = triage.path;
      baseSample.method = triage.method || "GET";
      stagedNotice = entry;
    }
    return {
      restored:
        savedDraft || triage
          ? {
              settings: baseSettings,
              revision: savedDraft?.revision ?? current.revision,
              sample: baseSample,
            }
          : undefined,
      stagedNotice,
    };
  });

  const [restored, restore] = useState(initialState.restored);
  const [collapsed, collapse] = useState(false);
  function jump(id: string) {
    collapse(id !== "find-rule" && id !== "find-managed");
    requestAnimationFrame(() => {
      const target = document.getElementById(id);
      target?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: "center" });
    });
  }
  const [stagedNotice, setStagedNotice] = useState(initialState.stagedNotice);
  const [dirty, markDirty] = useState(!!initialState.restored);
  const formRef = useRef<HTMLFormElement>(null);
  const [enabled, setEnabled] = useState<Partial<Record<WafKey, boolean>>>(
    () => {
      const keys = Object.keys(
        initialState.restored?.settings ?? current.settings,
      ).filter((k) => wafKeys.includes(k as WafKey));
      return Object.fromEntries(keys.map((k) => [k, true]));
    },
  );
  const [draft, stage] = useState<{
    settings: Record<string, Value>;
    sample: Record<string, string>;
    view: TrafficView;
    before?: TrafficView;
  }>();
  const [saved, markSaved] = useState(false);
  const [baseRevision, setBaseRevision] = useState(
    restored?.revision ?? current.revision,
  );
  const [resetId, reset] = useState(0);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [confirmApply, setConfirmApply] = useState(false);
  const stale = baseRevision !== current.revision;
  const scopeLabel = scope.app
    ? `${scope.environment}/${scope.app}`
    : scope.environment || "Global";
  const isGlobalScope = !scope.environment && !scope.app;
  const disablesWaf = Boolean(
    draft &&
    draft.view.effective.waf === "off" &&
    (current.effective.waf !== "off" ||
      (draft.settings.waf === "off" && current.settings.waf !== "off")),
  );
  const changesProfile =
    !!draft && draft.view.effective.wafProfile !== current.effective.wafProfile;
  const disablesSignatures =
    !!draft &&
    Array.isArray(draft.view.effective.wafDisabledRules) &&
    (draft.view.effective.wafDisabledRules as string[]).some(
      (id) =>
        !(current.effective.wafDisabledRules as string[] | undefined)?.includes(
          id,
        ),
    );
  const needsApplyConfirm = Boolean(
    draft &&
    (isGlobalScope || disablesWaf || changesProfile || disablesSignatures),
  );
  const [profile, setProfile] = useState(
    String(
      restored?.settings.wafProfile ??
        current.effective.wafProfile ??
        "curated",
    ),
  );
  const [level, setLevel] = useState(
    Number(
      restored?.settings.wafParanoia ?? current.effective.wafParanoia ?? 1,
    ),
  );
  const [disabledIds, setDisabledIds] = useState(
    (restored?.settings.wafDisabledRules ??
      current.effective.wafDisabledRules ??
      []) as string[],
  );
  const selectedProfile = enabled.wafProfile
    ? profile
    : (current.inherited.wafProfile ?? "curated");
  const managed = selectedProfile === "crs";
  const selectedLevel = enabled.wafParanoia
    ? level
    : Number(current.inherited.wafParanoia ?? 1);
  const selectedIds = enabled.wafDisabledRules
    ? disabledIds
    : ((current.inherited.wafDisabledRules ?? []) as string[]);
  const managedRules = current.crsRules ?? [];

  const curatedRules = current.curatedRules ?? [];
  const [search, setSearch] = useState("");
  const visibleRules = curatedRules.filter((rule) =>
    [rule.id, rule.description, rule.pattern].some((text) =>
      text.toLowerCase().includes(search.trim().toLowerCase()),
    ),
  );
  const customRuleIds = (
    (Array.isArray(restored?.settings.rules)
      ? restored.settings.rules
      : Array.isArray(current.effective.rules)
        ? current.effective.rules
        : []) as string[]
  )
    .map((line) => line.split(":")[0])
    .filter(Boolean);
  const ruleOptions = [
    ...(managed ? managedRules : curatedRules).map((r) => r.id),
    ...customRuleIds,
  ];

  useLayoutEffect(() => {
    if (
      !dirty ||
      stale ||
      !formRef.current ||
      formRef.current.querySelector("fieldset:disabled")
    ) {
      return;
    }
    const form = new FormData(formRef.current);
    const settings: Partial<Record<WafKey, Value>> = {};
    for (const key of wafKeys) {
      if (!enabled[key]) continue;
      const raw = String(form.get(key) ?? "");
      const initial = current.effective[key];
      settings[key] = Array.isArray(initial)
        ? raw.split("\n").filter(Boolean)
        : typeof initial === "number"
          ? raw.trim() !== "" && Number.isFinite(Number(raw))
            ? Number(raw)
            : initial
          : raw;
    }
    const sample = Object.fromEntries(
      ["method", "path", "address", "query", "body"].map((k) => [
        k,
        String(form.get(k) ?? ""),
      ]),
    );
    cache.write({ revision: baseRevision, settings, sample });
  });

  const [, tick] = useState(0);
  function changed() {
    markDirty(true);
    tick((n) => n + 1);
    markSaved(false);
    setConfirmApply(false);
    stage(undefined);
  }

  function reloadPolicy() {
    setProfile(String(current.effective.wafProfile ?? "curated"));
    setLevel(Number(current.effective.wafParanoia ?? 1));
    setDisabledIds((current.effective.wafDisabledRules ?? []) as string[]);
    cache.clear();
    restore(undefined);
    setStagedNotice("");
    markDirty(false);
    setConfirmApply(false);
    stage(undefined);
    markSaved(false);
    setBaseRevision(current.revision);
    setEnabled(
      Object.fromEntries(
        Object.keys(current.settings)
          .filter((k) => wafKeys.includes(k as WafKey))
          .map((k) => [k, true]),
      ),
    );
    reset((n) => n + 1);
    edit.reset();
  }

  const buildMergedSettings = (form: FormData) => {
    // Preserve all non-WAF overrides configured in Security rules.
    const merged: Record<string, Value> = {};
    for (const [k, v] of Object.entries(current.settings)) {
      if (!wafKeys.includes(k as WafKey)) {
        merged[k] = v;
      }
    }
    for (const key of wafKeys) {
      if (!enabled[key]) continue;
      const raw = String(form.get(key) ?? "").trim();
      const initial = current.effective[key];
      merged[key] = Array.isArray(initial)
        ? raw
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean)
        : typeof initial === "number"
          ? Number(raw)
          : raw;
    }
    return merged;
  };

  const edit = useMutation({
    mutationFn: async (form: FormData | null) => {
      if (!form && draft) {
        const result = await api<TrafficView>(
          "traffic",
          {
            action: "save",
            ...scope,
            settings: draft.settings,
            revision: draft.view.revision,
          },
          session.csrf,
        );
        setConfirmApply(false);
        stage(undefined);
        cache.clear();
        restore(undefined);
        setStagedNotice("");
        markDirty(false);
        setBaseRevision(result.revision);
        update(result);
        markSaved(true);
        await queries.invalidateQueries({ queryKey: ["traffic-revisions"] });
        return;
      }
      if (!form) return;
      const settings = buildMergedSettings(form);
      const sample = Object.fromEntries(
        ["method", "path", "address", "query", "body"].map((k) => [
          k,
          String(form.get(k) ?? "").trim(),
        ]),
      );
      const preview = (settings: Record<string, Value>) =>
        api<TrafficView>(
          "traffic",
          {
            action: "preview",
            ...scope,
            settings,
            revision: baseRevision,
            sample,
          },
          session.csrf,
        );
      const [view, before] = await Promise.all([
        preview(settings),
        stagedNotice ? preview(current.settings) : undefined,
      ]);
      stage({ settings, sample, view, before });
    },
  });

  const valueFor = (key: WafKey) =>
    restored?.settings[key] ?? current.effective[key];

  return (
    <>
      <form
        className="site"
        ref={formRef}
        onChange={(e) => {
          if (e.target.closest("[data-sample-only]")) {
            stage(undefined);
            markSaved(false);
            setConfirmApply(false);
            if (dirty) tick((n) => n + 1);
            return;
          }
          if (
            e.target.id !== "find-rule" &&
            !e.target.closest("[data-catalog-filter]")
          )
            changed();
        }}
        onSubmit={(e) => {
          e.preventDefault();
          edit.mutate(new FormData(e.currentTarget));
        }}
      >
        <h2>Web application firewall (WAF)</h2>
        {dirty && (
          <div className="actions">
            <strong>
              Unsaved WAF rules · {scope.app || scope.environment || "Global"}
            </strong>
            <button
              type="button"
              disabled={edit.isPending}
              onClick={() => setConfirmDiscard(true)}
            >
              Discard draft
            </button>
          </div>
        )}
        {stagedNotice && (
          <p role="status" className="warning">
            Staged exclusion <code>{stagedNotice}</code> from live traffic. Only
            the path and available method are copied. The peer is an example.
            Query and body start empty. The exclusion applies to all methods on
            this path. Preview and apply to save.
          </p>
        )}
        <div className="policy-summary">
          <strong>Active · {scopeLabel}</strong>
          <span>
            {current.effective.wafProfile === "crs"
              ? "OWASP CRS " + current.crsVersion
              : "Launcher curated"}
          </span>
          <span>Mode · {String(current.effective.waf)}</span>
          <span>
            PL{String(current.effective.wafParanoia ?? 1)} · Threshold{" "}
            {String(current.effective.threshold)}
          </span>
        </div>
        {current.invalid && <p role="alert">{current.warning}</p>}
        {stale && (
          <div role="alert" className="error">
            These rules changed while you were editing. Reload the current rules
            to discard this draft and review the changes.
            <button type="button" onClick={reloadPolicy}>
              Reload rules
            </button>
          </div>
        )}
        <MethodOptions />
        <div className="actions">
          <button
            type="button"
            onClick={() => jump(managed ? "find-managed" : "find-rule")}
          >
            Search rules
          </button>
          <button type="button" onClick={() => jump("test-sample")}>
            Test request
          </button>
          <button type="button" onClick={() => jump("review-waf")}>
            Review changes
          </button>
        </div>
        <div key={resetId} className="policy-groups">
          {current.crsVersion && (
            <fieldset
              className="policy-fields"
              disabled={edit.isPending || stale}
            >
              <legend>Managed rules</legend>
              <div className="release">
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={!!enabled.wafProfile}
                    onChange={(e) =>
                      setEnabled({ ...enabled, wafProfile: e.target.checked })
                    }
                  />
                  Override rule set
                </label>
                <span>
                  Inherited ·{" "}
                  {current.inherited.wafProfile === "crs"
                    ? "OWASP CRS"
                    : "Launcher curated"}
                </span>
                {enabled.wafProfile && (
                  <select
                    name="wafProfile"
                    aria-label="Rule set override"
                    value={profile}
                    onChange={(e) => setProfile(e.target.value)}
                  >
                    <option value="crs">OWASP CRS {current.crsVersion}</option>
                    <option value="curated">Launcher curated</option>
                  </select>
                )}
                <span>
                  {managed
                    ? "Official inbound rules bundled with this launcher release."
                    : "Launcher signatures from the embedded or signed local bundle."}{" "}
                  Custom rules remain active with either set.
                </span>
              </div>
              <div className="release">
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={!!enabled.wafParanoia}
                    onChange={(e) =>
                      setEnabled({ ...enabled, wafParanoia: e.target.checked })
                    }
                  />
                  Override paranoia level
                </label>
                <span>
                  Inherited · PL{String(current.inherited.wafParanoia)}
                </span>
                {enabled.wafParanoia && (
                  <select
                    name="wafParanoia"
                    aria-label="Paranoia level override"
                    value={level}
                    onChange={(e) => setLevel(Number(e.target.value))}
                  >
                    {[1, 2, 3, 4].map((pl) => (
                      <option key={pl} value={pl}>
                        Level {pl}
                      </option>
                    ))}
                  </select>
                )}
                <span>{wafLabels.wafParanoia[1]}</span>
              </div>
            </fieldset>
          )}
          {enabled.wafDisabledRules && (
            <input
              type="hidden"
              name="wafDisabledRules"
              value={disabledIds.join("\n")}
            />
          )}
          {current.crsVersion &&
            selectedProfile !== current.effective.wafProfile && (
              <p className="warning" role="status">
                Switching rule sets changes coverage. Review inherited modes and
                child overrides. Test in Detect mode before enabling
                enforcement. Curated category selections do not apply to CRS.
              </p>
            )}
          <fieldset
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>Mode, threshold and automatic bans</legend>
            {(["waf", "threshold", "banAfter", "banMinutes"] as WafKey[]).map(
              (key) => {
                const [title, hint] = wafLabels[key];
                const value = valueFor(key);
                return (
                  <div className="release" key={key}>
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={!!enabled[key]}
                        onChange={(e) =>
                          setEnabled({ ...enabled, [key]: e.target.checked })
                        }
                      />
                      {title}
                    </label>
                    <span>Inherited · {display(current.inherited[key])}</span>
                    {key in current.settings && (
                      <strong>
                        Active · {display(current.effective[key])}
                      </strong>
                    )}
                    {enabled[key] && (
                      <>
                        {key === "waf" ? (
                          <select
                            name={key}
                            aria-label={title + " override"}
                            defaultValue={String(value)}
                          >
                            <option value="detect">Detect</option>
                            <option value="challenge">Challenge</option>
                            <option value="block">Block</option>
                            <option value="off">Off</option>
                          </select>
                        ) : (
                          <input
                            aria-label={title + " override"}
                            name={key}
                            type="number"
                            defaultValue={Number(value)}
                            min={key === "banAfter" ? 0 : 1}
                            max={
                              key === "threshold"
                                ? 100
                                : key === "banAfter"
                                  ? 10000
                                  : 1440
                            }
                            required
                          />
                        )}
                        <p className="hint">{hint}</p>
                      </>
                    )}
                  </div>
                );
              },
            )}
          </fieldset>

          {managed && (
            <fieldset
              className="policy-fields"
              disabled={edit.isPending || stale}
            >
              <legend>OWASP Core Rule Set {current.crsVersion}</legend>
              <div className="release">
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={!!enabled.wafDisabledRules}
                    onChange={(e) =>
                      setEnabled({
                        ...enabled,
                        wafDisabledRules: e.target.checked,
                      })
                    }
                  />
                  Override disabled signature IDs
                </label>
                <span>{wafLabels.wafDisabledRules[1]}</span>
                {selectedIds.length > 0 && (
                  <span>Disabled IDs · {selectedIds.join(", ")}</span>
                )}
                <button
                  type="button"
                  aria-expanded={!collapsed}
                  onClick={() => collapse(!collapsed)}
                >
                  {collapsed ? "Show" : "Hide"} rule catalogue
                </button>
                <div hidden={collapsed}>
                  <ManagedCatalog
                    rules={managedRules}
                    level={selectedLevel}
                    disabled={selectedIds}
                    editable={!!enabled.wafDisabledRules}
                    onChange={(ids) => {
                      setDisabledIds(ids);
                      changed();
                    }}
                  />
                </div>
              </div>
            </fieldset>
          )}
          <fieldset
            hidden={managed}
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>Curated rules ({curatedRules.length})</legend>
            <div className="release">
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={!!enabled.disabledRules}
                  onChange={(e) =>
                    setEnabled({ ...enabled, disabledRules: e.target.checked })
                  }
                />
                {wafLabels.disabledRules[0]}
              </label>
              <span>
                Inherited disabled · {display(current.inherited.disabledRules)}
              </span>
              {"disabledRules" in current.settings && (
                <strong>
                  Active disabled · {display(current.effective.disabledRules)}
                </strong>
              )}
              <label>
                Find a curated rule
                <input
                  type="search"
                  id="find-rule"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Rule ID, description or pattern"
                  onKeyDown={(e) => {
                    if (e.key === "Enter") e.preventDefault();
                  }}
                />
              </label>
              <small>
                {visibleRules.length} of {curatedRules.length} rules
              </small>
              {enabled.disabledRules ? (
                <>
                  <CuratedRuleSelector
                    rules={visibleRules}
                    initialDisabled={
                      Array.isArray(valueFor("disabledRules"))
                        ? (valueFor("disabledRules") as string[])
                        : []
                    }
                    changed={changed}
                  />
                  <p className="hint">{wafLabels.disabledRules[1]}</p>
                </>
              ) : (
                <div className="curated-rules">
                  {visibleRules.map((rule) => {
                    const effDisabled = Array.isArray(
                      current.effective.disabledRules,
                    )
                      ? current.effective.disabledRules.includes(rule.id)
                      : false;
                    return (
                      <div className="curated-rule-row" key={rule.id}>
                        <div>
                          <code>{rule.id}</code>{" "}
                          <span className="badge">+{rule.score}</span>{" "}
                          <span className={effDisabled ? "warning" : "healthy"}>
                            {effDisabled ? "Disabled" : "Enabled"}
                          </span>
                        </div>
                        <span>{rule.description}</span>
                        <small>
                          Pattern: <code>{rule.pattern}</code>
                        </small>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </fieldset>

          <fieldset
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>Custom rules and exclusions</legend>
            <div className="release">
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={!!enabled.rules}
                  onChange={(e) =>
                    setEnabled({ ...enabled, rules: e.target.checked })
                  }
                />
                {wafLabels.rules[0]}
              </label>
              <span>Inherited · {display(current.inherited.rules)}</span>
              {"rules" in current.settings && (
                <strong>Active · {display(current.effective.rules)}</strong>
              )}
              {enabled.rules && (
                <>
                  <PolicyRows
                    name="rules"
                    initial={
                      Array.isArray(valueFor("rules"))
                        ? (valueFor("rules") as string[])
                        : []
                    }
                    changed={changed}
                  />
                  <p className="hint">{wafLabels.rules[1]}</p>
                </>
              )}
            </div>

            <div className="release">
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={!!enabled.exclude}
                  onChange={(e) =>
                    setEnabled({ ...enabled, exclude: e.target.checked })
                  }
                />
                {wafLabels.exclude[0]}
              </label>
              <span>Inherited · {display(current.inherited.exclude)}</span>
              {"exclude" in current.settings && (
                <strong>Active · {display(current.effective.exclude)}</strong>
              )}
              {enabled.exclude && (
                <>
                  <ExclusionBuilder
                    initial={
                      Array.isArray(valueFor("exclude"))
                        ? (valueFor("exclude") as string[])
                        : []
                    }
                    ruleOptions={ruleOptions}
                    changed={changed}
                  />
                  <p className="hint">{wafLabels.exclude[1]}</p>
                </>
              )}
            </div>
          </fieldset>
        </div>

        <h2 id="test-sample" tabIndex={-1}>
          Test a sample request
        </h2>
        <p>
          Evaluate WAF rules, exclusions, and anomaly score at this scope
          without contacting an application.
        </p>
        <fieldset
          key={"waf-sample-" + resetId}
          className="policy-fields"
          data-sample-only="true"
          disabled={edit.isPending || stale}
        >
          <label>
            Peer IP
            <input
              name="address"
              defaultValue={restored?.sample.address ?? "192.0.2.10"}
              required
            />
          </label>
          <label>
            Request method
            <input
              name="method"
              list="request-methods"
              defaultValue={restored?.sample.method ?? "GET"}
              pattern="[A-Z]{1,20}"
              required
            />
          </label>
          <label>
            Application path
            <input
              name="path"
              defaultValue={restored?.sample.path ?? "/"}
              pattern="/.*"
              required
            />
          </label>
          <label>
            Sample query string
            <input
              name="query"
              defaultValue={restored?.sample.query ?? ""}
              placeholder="Optional, e.g. url=javascript:1"
            />
          </label>
          <label>
            Sample body
            <input
              name="body"
              defaultValue={restored?.sample.body ?? ""}
              placeholder="Optional text or JSON payload"
            />
          </label>
        </fieldset>
        <button
          id="review-waf"
          type="submit"
          disabled={edit.isPending || stale}
        >
          Preview WAF rules
        </button>
        <Feedback error={edit.error} />
        {saved && <p role="status">WAF policy saved</p>}
        {draft && !stale && (
          <section className="release">
            {draft.before && (
              <p>
                Same sample · {draft.sample.method} {draft.sample.path} ·
                Current decision · {draft.before.decision} · Proposed decision ·{" "}
                {draft.view.decision}
              </p>
            )}
            <strong role="status">
              Sample decision · {draft.view.decision}
            </strong>
            {draft.view.sampleMatches &&
              draft.view.sampleMatches.length > 0 && (
                <span>
                  Matched rules · Score {draft.view.sampleScore ?? 0} of{" "}
                  {String(draft.view.effective.threshold)} ·{" "}
                  {draft.view.sampleMatches
                    .map((m) => `${m.id} +${m.score}`)
                    .join(", ")}
                </span>
              )}
            {draft.view.warning && <p role="alert">{draft.view.warning}</p>}
            <strong>WAF changes at this scope</strong>
            {[false, true].map((same) => {
              const keys = wafKeys.filter(
                (key) =>
                  JSON.stringify(draft.settings[key]) !==
                    JSON.stringify(current.settings[key]) &&
                  (JSON.stringify(current.effective[key]) ===
                    JSON.stringify(draft.view.effective[key])) ===
                    same,
              );
              return (
                keys.length > 0 && (
                  <div key={String(same)}>
                    <strong>
                      {same
                        ? "Inheritance only · Same effective value"
                        : "Effective changes"}
                    </strong>
                    {keys.map((key) => (
                      <p key={key}>
                        {wafLabels[key][0]} ·{" "}
                        {current.settings[key] === undefined
                          ? "Inherited"
                          : "Local"}{" "}
                        {display(current.effective[key])} →{" "}
                        {draft.settings[key] === undefined
                          ? "Inherited"
                          : "Local"}{" "}
                        {display(draft.view.effective[key])}
                      </p>
                    ))}
                  </div>
                )
              );
            })}
            <strong>
              Applies to{" "}
              {scope.app
                ? scope.environment + "/" + scope.app
                : scope.environment || "all environments"}
            </strong>
            <button
              type="button"
              className="primary"
              disabled={edit.isPending}
              onClick={() => {
                if (needsApplyConfirm) {
                  edit.reset();
                  setConfirmApply(true);
                } else {
                  edit.mutate(null);
                }
              }}
            >
              Apply policy
            </button>
          </section>
        )}
      </form>
      <ConfirmDialog
        open={Boolean(confirmApply && draft && !stale)}
        title={
          disablesWaf
            ? "Disable WAF protection"
            : changesProfile
              ? "Change WAF rule set"
              : disablesSignatures
                ? "Disable WAF signatures"
                : "Apply Global WAF policy"
        }
        ariaLabel="Confirm WAF policy apply"
        message={`Apply WAF policy changes to ${isGlobalScope ? "Global (all environments)" : scopeLabel}?`}
        impact={
          draft && (
            <>
              {isGlobalScope && (
                <p role="alert" className="warning">
                  Global scope changes apply to all environments and
                  applications without explicit overrides.
                </p>
              )}
              {changesProfile && (
                <p role="alert">
                  The new rule set replaces the current baseline for every
                  inheriting scope. Check for child applications already in
                  Block or Challenge mode.
                </p>
              )}
              {disablesSignatures && (
                <p role="alert">
                  This change disables signatures throughout the selected scope.
                </p>
              )}
              {disablesWaf && (
                <p role="alert" className="warning">
                  This update turns WAF protection off for {scopeLabel}.
                </p>
              )}
              {draft.view.warning && <p role="alert">{draft.view.warning}</p>}
            </>
          )
        }
        confirmLabel="Apply policy"
        pendingLabel="Applying…"
        danger
        isPending={edit.isPending}
        error={confirmApply ? edit.error : null}
        onConfirm={() => edit.mutate(null)}
        onClose={() => {
          setConfirmApply(false);
          if (!edit.isPending) edit.reset();
        }}
      />
      <ConfirmDialog
        open={confirmDiscard}
        title="Discard unsaved WAF rules"
        message={`Discard unsaved WAF changes for ${scope.app || scope.environment || "Global"}?`}
        hint="The form will reload the currently active WAF rules for this scope."
        confirmLabel="Discard draft"
        danger
        onConfirm={() => {
          setConfirmDiscard(false);
          reloadPolicy();
        }}
        onClose={() => setConfirmDiscard(false)}
      />
    </>
  );
}
