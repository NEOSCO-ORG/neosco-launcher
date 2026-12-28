import { useLayoutEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { useDraft } from "./drafts";
import {
  MethodOptions,
  type CuratedRule,
  type WAFException,
} from "./PolicyInputs";
import { Feedback } from "./shared";
import {
  CuratedRuleSelector,
  WafFieldControl,
  formatWafSetting,
  parseWafFormValue,
  wafFieldLabels,
  wafKeySet,
  wafKeys,
  type PolicyValue,
  type WafKey,
} from "./WafControls";

export type { CuratedRule, PolicyValue, WafKey };
export { wafKeys };

export type Scope = { environment: string; app: string };
export type Route = Scope & { alias: string; domain: string; port: number };
export type WafMatch = {
  id: string;
  score: number;
  target?: string;
  action?: string;
};
export type WafTriageDraft = {
  rule: string;
  path: string;
  method?: string;
};
export type BotTriageDraft = {
  path: string;
};

export type TrafficView = {
  settings: Record<string, PolicyValue>;
  inherited: Record<string, PolicyValue>;
  effective: Record<string, PolicyValue>;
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

const modeChallengeKeys: WafKey[] = [
  "waf",
  "wafParanoia",
  "challengeFallback",
  "threshold",
  "challengeDifficulty",
  "challengeTTL",
  "bodyInspectBytes",
  "bodyOverflow",
  "banAfter",
  "banMinutes",
];

const customExceptionKeys: WafKey[] = [
  "rules",
  "secLangRules",
  "wafExceptions",
  "exclude",
];

function sameExceptionTarget(a: WAFException, b: WAFException): boolean {
  const norm = (list?: string[]) => (list ?? []).join(",");
  return (
    norm(a.ruleIds) === norm(b.ruleIds) &&
    norm(a.paths) === norm(b.paths) &&
    norm(a.methods) === norm(b.methods) &&
    !(a.params?.length || a.headers?.length || a.sources?.length)
  );
}

type StagedWafNotice = {
  rule: string;
  path: string;
  method?: string;
};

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
    settings: Partial<Record<WafKey, PolicyValue>>;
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
    const currentWafSettings = Object.fromEntries(
      Object.entries(current.settings).filter(([k]) => wafKeySet.has(k)),
    ) as Partial<Record<WafKey, PolicyValue>>;
    const baseSettings: Partial<Record<WafKey, PolicyValue>> = {
      ...(savedDraft ? savedDraft.settings : currentWafSettings),
    };
    const baseSample: Record<string, string> = {
      ...savedDraft?.sample,
    };
    let stagedNotice: StagedWafNotice | null = null;
    if (triage && triage.rule && triage.path) {
      const method = triage.method?.trim().toUpperCase() || undefined;
      const nextException: WAFException = {
        ruleIds: [triage.rule],
        paths: [triage.path],
        ...(method ? { methods: [method] } : {}),
      };
      const existing = (
        Array.isArray(baseSettings.wafExceptions)
          ? baseSettings.wafExceptions
          : Array.isArray(current.effective.wafExceptions)
            ? current.effective.wafExceptions
            : []
      ) as WAFException[];
      baseSettings.wafExceptions = existing.some((ex) =>
        sameExceptionTarget(ex, nextException),
      )
        ? existing
        : [...existing, nextException];
      baseSample.path = triage.path;
      if (method) {
        baseSample.method = method;
      }
      stagedNotice = { rule: triage.rule, path: triage.path, method };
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
  const [stagedNotice, setStagedNotice] = useState<StagedWafNotice | null>(
    initialState.stagedNotice,
  );
  const [dirty, markDirty] = useState(!!initialState.restored);
  const formRef = useRef<HTMLFormElement>(null);
  const [enabled, setEnabled] = useState<Partial<Record<WafKey, boolean>>>(
    () => {
      const keys = initialState.restored
        ? Object.keys(initialState.restored.settings)
        : Object.keys(current.settings).filter((k) => wafKeySet.has(k));
      return Object.fromEntries(keys.map((k) => [k, true]));
    },
  );
  const [draft, stage] = useState<{
    settings: Record<string, PolicyValue>;
    sample: Record<string, string>;
    view: TrafficView;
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
  const needsApplyConfirm = Boolean(draft && (isGlobalScope || disablesWaf));

  const curatedRules = current.curatedRules ?? [];
  const wafCategories = current.wafCategories ?? [];
  const customRules = (
    Array.isArray(restored?.settings.rules)
      ? restored.settings.rules
      : Array.isArray(current.effective.rules)
        ? current.effective.rules
        : []
  ) as string[];

  const valueFor = (key: WafKey) =>
    restored?.settings[key] ?? current.effective[key];

  const inheritedLegacyDisabled = Array.isArray(current.inherited.disabledRules)
    ? (current.inherited.disabledRules as string[])
    : [];
  const activeLegacyDisabled = enabled.disabledRules
    ? Array.isArray(valueFor("disabledRules"))
      ? (valueFor("disabledRules") as string[])
      : []
    : [];
  const effectiveLegacyDisabled = enabled.disabledRules
    ? activeLegacyDisabled
    : inheritedLegacyDisabled;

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
    const settings: Partial<Record<WafKey, PolicyValue>> = {};
    for (const key of wafKeys) {
      if (!enabled[key]) continue;
      settings[key] = parseWafFormValue(
        key,
        form,
        current.effective[key],
        true,
      );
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
    cache.clear();
    restore(undefined);
    setStagedNotice(null);
    markDirty(false);
    setConfirmApply(false);
    stage(undefined);
    markSaved(false);
    setBaseRevision(current.revision);
    setEnabled(
      Object.fromEntries(
        Object.keys(current.settings)
          .filter((k) => wafKeySet.has(k))
          .map((k) => [k, true]),
      ),
    );
    reset((n) => n + 1);
    edit.reset();
  }

  const buildMergedSettings = (form: FormData) => {
    // Preserve all non-WAF overrides configured in Security rules or via API (including rateRules).
    const merged: Record<string, PolicyValue> = {};
    for (const [k, v] of Object.entries(current.settings)) {
      if (!wafKeySet.has(k)) {
        merged[k] = v;
      }
    }
    for (const key of wafKeys) {
      if (!enabled[key]) continue;
      merged[key] = parseWafFormValue(key, form, current.effective[key], false);
    }
    return merged;
  };

  function migrateLegacyDisabled() {
    const existingModern = Array.isArray(valueFor("wafDisabledRules"))
      ? (valueFor("wafDisabledRules") as string[])
      : [];
    const mergedDisabled = [
      ...new Set([...existingModern, ...activeLegacyDisabled]),
    ];
    const nextSettings: Partial<Record<WafKey, PolicyValue>> = {
      ...restored?.settings,
      wafDisabledRules: mergedDisabled,
    };
    delete nextSettings.disabledRules;
    restore({
      settings: nextSettings,
      revision: baseRevision,
      sample: restored?.sample ?? {},
    });
    setEnabled((prev) => ({
      ...prev,
      wafDisabledRules: true,
      disabledRules: false,
    }));
    reset((n) => n + 1);
    changed();
  }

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
        setStagedNotice(null);
        markDirty(false);
        setBaseRevision(result.revision);
        setEnabled(
          Object.fromEntries(
            Object.keys(result.settings)
              .filter((k) => wafKeySet.has(k))
              .map((k) => [k, true]),
          ),
        );
        reset((n) => n + 1);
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
      const view = await api<TrafficView>(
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
      stage({ settings, sample, view });
    },
  });

  const renderFieldCard = (key: WafKey) => {
    const [title, hint] = wafFieldLabels[key];
    const value = valueFor(key);
    const wide = key === "ruleOverrides" || key === "wafExceptions";
    return (
      <div className={wide ? "release waf-wide-card" : "release"} key={key}>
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
        <span>Inherited · {formatWafSetting(key, current.inherited[key])}</span>
        {key in current.settings && (
          <strong>
            Active · {formatWafSetting(key, current.effective[key])}
          </strong>
        )}
        {enabled[key] && (
          <>
            <WafFieldControl
              fieldKey={key}
              title={title}
              value={value}
              curatedRules={curatedRules}
              wafCategories={wafCategories}
              customRules={customRules}
              legacyDisabledRules={effectiveLegacyDisabled}
              useStructuredExclude={key === "exclude"}
              changed={changed}
            />
            <p className="hint">{hint}</p>
          </>
        )}
      </div>
    );
  };

  return (
    <>
      <form
        className="site"
        ref={formRef}
        onChange={changed}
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
          <p role="status" className="staged-callout">
            Staged WAF exception for rule <code>{stagedNotice.rule}</code> on{" "}
            <code>
              {stagedNotice.method ? `${stagedNotice.method} ` : ""}
              {stagedNotice.path}
            </code>{" "}
            from Live traffic. Preview and apply to save.
          </p>
        )}
        <p>
          Configure WAF enforcement, Proof-of-Work challenge settings, OWASP
          paranoia, curated rules, per-rule overrides, SecLang directives, and
          scoped exceptions without losing other security rules.
        </p>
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
        <div key={resetId} className="policy-groups">
          {enabled.disabledRules && (
            <input
              type="hidden"
              name="disabledRules"
              value={activeLegacyDisabled.join("\n")}
            />
          )}
          <fieldset
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>Mode, challenge and paranoia</legend>
            {modeChallengeKeys.map(renderFieldCard)}
          </fieldset>

          <fieldset
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>
              Curated rules ({curatedRules.length}) and per-rule overrides
            </legend>
            {renderFieldCard("wafCategories")}

            <div className="release waf-wide-card">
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
                {wafFieldLabels.wafDisabledRules[0]}
              </label>
              <span>
                Inherited disabled ·{" "}
                {formatWafSetting(
                  "wafDisabledRules",
                  current.inherited.wafDisabledRules,
                )}
              </span>
              {"wafDisabledRules" in current.settings && (
                <strong>
                  Active disabled ·{" "}
                  {formatWafSetting(
                    "wafDisabledRules",
                    current.effective.wafDisabledRules,
                  )}
                </strong>
              )}
              {(activeLegacyDisabled.length > 0 ||
                inheritedLegacyDisabled.length > 0) && (
                <div className="staged-callout">
                  {activeLegacyDisabled.length > 0 ? (
                    <>
                      <span>
                        Legacy <code>disabledRules</code> active at this scope:{" "}
                        <code>{activeLegacyDisabled.join(", ")}</code>. These
                        entries are preserved on save until migrated.
                      </span>
                      <div className="actions">
                        <button
                          type="button"
                          onClick={migrateLegacyDisabled}
                          disabled={edit.isPending || stale}
                        >
                          Migrate legacy entries to wafDisabledRules
                        </button>
                      </div>
                    </>
                  ) : (
                    <span>
                      Inherited legacy <code>disabledRules</code>:{" "}
                      <code>{inheritedLegacyDisabled.join(", ")}</code>.
                    </span>
                  )}
                </div>
              )}
              {enabled.wafDisabledRules ? (
                <>
                  <CuratedRuleSelector
                    rules={curatedRules}
                    initialDisabled={
                      Array.isArray(valueFor("wafDisabledRules"))
                        ? (valueFor("wafDisabledRules") as string[])
                        : []
                    }
                    legacyDisabled={effectiveLegacyDisabled}
                    changed={changed}
                  />
                  <p className="hint">{wafFieldLabels.wafDisabledRules[1]}</p>
                </>
              ) : (
                <CuratedRuleSelector
                  rules={curatedRules}
                  initialDisabled={
                    Array.isArray(current.effective.wafDisabledRules)
                      ? (current.effective.wafDisabledRules as string[])
                      : []
                  }
                  legacyDisabled={effectiveLegacyDisabled}
                  readOnly
                />
              )}
            </div>

            {renderFieldCard("ruleOverrides")}
          </fieldset>

          <fieldset
            className="policy-fields"
            disabled={edit.isPending || stale}
          >
            <legend>Custom rules, SecLang and exceptions</legend>
            {customExceptionKeys.map(renderFieldCard)}
          </fieldset>
        </div>

        <h2>Test a sample request</h2>
        <p>
          Evaluate WAF rules, exclusions, and anomaly score at this scope
          without contacting an application.
        </p>
        <fieldset
          key={"waf-sample-" + resetId}
          className="policy-fields"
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
        <button type="submit" disabled={edit.isPending || stale}>
          Preview WAF rules
        </button>
        <Feedback error={edit.error} />
        {saved && <p role="status">WAF policy saved</p>}
        {draft && !stale && (
          <section className="release">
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
            {wafKeys
              .filter(
                (key) =>
                  JSON.stringify(draft.settings[key]) !==
                  JSON.stringify(current.settings[key]),
              )
              .map((key) => (
                <p key={key}>
                  {wafFieldLabels[key][0]} ·{" "}
                  {formatWafSetting(key, current.effective[key])} →{" "}
                  {formatWafSetting(key, draft.view.effective[key])}
                  {draft.settings[key] === undefined && " (inherited)"}
                </p>
              ))}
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
          disablesWaf ? "Disable WAF protection" : "Apply Global WAF policy"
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
