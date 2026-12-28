import { useState } from "react";
import { Plus } from "lucide-react";
import {
  PolicyRows,
  RuleOverridesEditor,
  SecLangEditor,
  WAFCategoryChoices,
  WAFExceptionsEditor,
  formatRuleOverrides,
  formatWAFExceptions,
  type CuratedRule,
  type RateRule,
  type WAFCategoryOption,
  type WAFException,
} from "./PolicyInputs";

export type PolicyValue =
  | string
  | string[]
  | number
  | boolean
  | Record<string, string>
  | WAFException[]
  | RateRule[];

export type WafKey =
  | "waf"
  | "challengeFallback"
  | "challengeTTL"
  | "challengeDifficulty"
  | "wafParanoia"
  | "threshold"
  | "bodyInspectBytes"
  | "bodyOverflow"
  | "wafCategories"
  | "wafDisabledRules"
  | "disabledRules"
  | "ruleOverrides"
  | "rules"
  | "secLangRules"
  | "wafExceptions"
  | "exclude"
  | "banAfter"
  | "banMinutes";

export const wafKeys: WafKey[] = [
  "waf",
  "challengeFallback",
  "challengeTTL",
  "challengeDifficulty",
  "wafParanoia",
  "threshold",
  "bodyInspectBytes",
  "bodyOverflow",
  "wafCategories",
  "wafDisabledRules",
  "disabledRules",
  "ruleOverrides",
  "rules",
  "secLangRules",
  "wafExceptions",
  "exclude",
  "banAfter",
  "banMinutes",
];

export const wafKeySet = new Set<string>(wafKeys);

export const wafFieldLabels: Record<WafKey, [string, string]> = {
  waf: [
    "WAF mode",
    "Detect records matches without blocking. Challenge serves a local Proof-of-Work interstitial to browsers. Block rejects scores at or above the threshold.",
  ],
  challengeFallback: [
    "Non-browser challenge fallback",
    "Action for API or non-idempotent requests when a WAF rule requires a challenge. Detect logs without blocking; Block returns HTTP 403 without auto-banning.",
  ],
  challengeTTL: [
    "Challenge clearance minutes",
    "From 1 to 1,440 minutes. Signed HttpOnly clearance cookie lifetime after solving a local Proof-of-Work challenge.",
  ],
  challengeDifficulty: [
    "Challenge difficulty (bits)",
    "Leading zero bits (1 to 24) required for the local SHA-256 Proof-of-Work puzzle.",
  ],
  wafParanoia: [
    "WAF paranoia level",
    "Level 1 enables core OWASP signatures with the lowest false positives. Levels 2 to 4 add progressively stricter rules.",
  ],
  threshold: [
    "WAF threshold",
    "Combined score from 1 to 100. Each rule contributes once.",
  ],
  bodyInspectBytes: [
    "WAF body inspection limit",
    "Maximum raw or decompressed body bytes inspected by the WAF (1,024 to 1,048,576 bytes). Default is 131,072 bytes (128 KiB).",
  ],
  bodyOverflow: [
    "WAF body overflow action",
    "Action when a raw or decompressed body exceeds the inspection limit. Detect logs an event without blocking; Block rejects when WAF is in block mode.",
  ],
  wafCategories: [
    "Managed WAF rule categories",
    "Select the OWASP rule categories to evaluate locally from the active signature bundle.",
  ],
  wafDisabledRules: [
    "Disabled curated rule IDs",
    "Uncheck a managed rule to disable it at this scope via wafDisabledRules. Disabling a curated rule reduces protection.",
  ],
  disabledRules: [
    "Disabled curated rules (legacy)",
    "Legacy curated rule disable list preserved for backward compatibility. Migrate entries into wafDisabledRules to manage them uniformly.",
  ],
  ruleOverrides: [
    "Per-rule WAF overrides",
    "Override enforcement mode for individual curated or custom rules without changing other rules.",
  ],
  rules: [
    "Custom WAF rules",
    "Up to 64 custom rules. Each matching expression contributes its score once. Use unique lowercase names.",
  ],
  secLangRules: [
    "SecLang WAF rules",
    "Up to 64 ModSecurity/Coraza directives (SecRule, SecRuleRemoveById, SecRuleUpdateTargetById). File access and engine-mode directives are blocked.",
  ],
  wafExceptions: [
    "Scoped WAF exceptions",
    "Suppress false positives for specific methods, path matchers, rules, parameters, headers, or source networks.",
  ],
  exclude: [
    "WAF exclusions (legacy)",
    "Exact application paths or rule-id:/path exclusions. Prefer scoped WAF exceptions for new entries.",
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

export const wafNumericLimits: Partial<Record<WafKey, [number, number]>> = {
  challengeTTL: [1, 1440],
  challengeDifficulty: [1, 24],
  banAfter: [0, 10000],
  banMinutes: [1, 1440],
  threshold: [1, 100],
  bodyInspectBytes: [1024, 1048576],
  wafParanoia: [1, 4],
};

export function formatWafSetting(
  key: WafKey,
  value: PolicyValue | undefined,
): string {
  if (value === undefined) return "Not set";
  if (
    key === "ruleOverrides" &&
    value &&
    typeof value === "object" &&
    !Array.isArray(value)
  ) {
    return formatRuleOverrides(value as Record<string, string>);
  }
  if (key === "wafExceptions" && Array.isArray(value)) {
    return formatWAFExceptions(value as WAFException[]);
  }
  if (Array.isArray(value)) {
    return (value as string[]).join(", ") || "No entries";
  }
  if (typeof value === "boolean") {
    return value ? "Enabled" : "Disabled";
  }
  if (typeof value === "object" && value !== null) {
    return formatRuleOverrides(value as Record<string, string>);
  }
  return value.toLocaleString();
}

export function parseWafFormValue(
  key: WafKey,
  form: FormData,
  initial: PolicyValue | undefined,
  forDraft = false,
): PolicyValue {
  const raw = forDraft
    ? String(form.get(key) ?? "")
    : String(form.get(key) ?? "").trim();
  if (key === "ruleOverrides") {
    try {
      return JSON.parse(raw || "{}") as Record<string, string>;
    } catch {
      return (initial as Record<string, string>) ?? {};
    }
  }
  if (key === "wafExceptions") {
    try {
      return JSON.parse(raw || "[]") as WAFException[];
    } catch {
      return (initial as WAFException[]) ?? [];
    }
  }
  if (Array.isArray(initial)) {
    return raw
      .split("\n")
      .map((s) => (forDraft ? s : s.trim()))
      .filter(Boolean);
  }
  if (typeof initial === "number") {
    if (forDraft) {
      return raw.trim() !== "" && Number.isFinite(Number(raw))
        ? Number(raw)
        : initial;
    }
    return Number(raw);
  }
  if (typeof initial === "boolean") {
    return form.has(key);
  }
  return raw;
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

export function ExclusionBuilder({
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
        Add legacy exclusion
      </button>
    </>
  );
}

export function CuratedRuleSelector({
  rules,
  initialDisabled,
  legacyDisabled = [],
  readOnly = false,
  changed,
}: {
  rules: CuratedRule[];
  initialDisabled: string[];
  legacyDisabled?: string[];
  readOnly?: boolean;
  changed?: () => void;
}) {
  const [disabled, setDisabled] = useState<string[]>(initialDisabled);
  const [filter, setFilter] = useState("");
  const legacySet = new Set(legacyDisabled);
  const query = filter.trim().toLowerCase();
  const visibleRules = query
    ? rules.filter(
        (rule) =>
          rule.id.toLowerCase().includes(query) ||
          rule.description.toLowerCase().includes(query),
      )
    : rules;
  const toggle = (id: string, active: boolean) => {
    setDisabled((prev) =>
      active ? prev.filter((item) => item !== id) : [...new Set([...prev, id])],
    );
    changed?.();
  };
  return (
    <div className="curated-rules">
      {!readOnly && (
        <input
          type="hidden"
          name="wafDisabledRules"
          value={disabled.join("\n")}
        />
      )}
      {rules.length > 6 && (
        <div className="rule-filter-bar">
          <input
            type="search"
            aria-label="Filter curated rules"
            placeholder="Filter rules by ID..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.preventDefault();
            }}
          />
          <small>
            Showing {visibleRules.length} of {rules.length} rules
          </small>
        </div>
      )}
      {visibleRules.map((rule) => {
        const disabledByModern = disabled.includes(rule.id);
        const disabledByLegacy = legacySet.has(rule.id);
        const isActive = !disabledByModern && !disabledByLegacy;
        return (
          <div className="curated-rule-row" key={rule.id}>
            {readOnly ? (
              <div>
                <code>{rule.id}</code>{" "}
                <span className="badge">+{rule.score}</span>{" "}
                <span className={isActive ? "healthy" : "warning"}>
                  {isActive
                    ? "Enabled"
                    : disabledByLegacy && !disabledByModern
                      ? "Disabled (legacy)"
                      : "Disabled"}
                </span>
              </div>
            ) : (
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={!disabledByModern}
                  onChange={(e) => toggle(rule.id, e.target.checked)}
                />
                <code>{rule.id}</code>
                <span className="badge">+{rule.score}</span>
                {disabledByLegacy && (
                  <span className="warning">legacy disabled</span>
                )}
              </label>
            )}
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

export function WafFieldControl({
  fieldKey,
  title,
  value,
  curatedRules,
  wafCategories,
  customRules,
  legacyDisabledRules,
  useStructuredExclude = false,
  changed,
}: {
  fieldKey: WafKey;
  title: string;
  value: PolicyValue | undefined;
  curatedRules: CuratedRule[];
  wafCategories: WAFCategoryOption[];
  customRules: string[];
  legacyDisabledRules?: string[];
  useStructuredExclude?: boolean;
  changed: () => void;
}) {
  if (fieldKey === "waf") {
    return (
      <select
        name={fieldKey}
        aria-label={title + " override"}
        defaultValue={String(value ?? "detect")}
      >
        <option value="detect">Detect</option>
        <option value="challenge">Challenge</option>
        <option value="block">Block</option>
        <option value="off">Off</option>
      </select>
    );
  }
  if (fieldKey === "challengeFallback") {
    return (
      <select
        name={fieldKey}
        aria-label={title + " override"}
        defaultValue={String(value ?? "detect")}
      >
        <option value="detect">Detect (log only)</option>
        <option value="block">Block (HTTP 403, no ban)</option>
      </select>
    );
  }
  if (fieldKey === "bodyOverflow") {
    return (
      <select
        name={fieldKey}
        aria-label={title + " override"}
        defaultValue={String(value ?? "detect")}
      >
        <option value="detect">Detect</option>
        <option value="block">Block</option>
        <option value="allow">Allow</option>
      </select>
    );
  }
  if (fieldKey === "wafParanoia") {
    return (
      <select
        name={fieldKey}
        aria-label={title + " override"}
        defaultValue={String(value ?? 1)}
      >
        <option value="1">1 — Baseline (lowest false positives)</option>
        <option value="2">2 — Moderate</option>
        <option value="3">3 — Strict</option>
        <option value="4">4 — Maximum</option>
      </select>
    );
  }
  if (fieldKey === "wafCategories") {
    return (
      <WAFCategoryChoices
        name={fieldKey}
        initial={Array.isArray(value) ? (value as string[]) : []}
        options={wafCategories}
        changed={changed}
      />
    );
  }
  if (fieldKey === "wafDisabledRules") {
    if (curatedRules.length > 0) {
      return (
        <CuratedRuleSelector
          rules={curatedRules}
          initialDisabled={Array.isArray(value) ? (value as string[]) : []}
          legacyDisabled={legacyDisabledRules}
          changed={changed}
        />
      );
    }
    return (
      <textarea
        name={fieldKey}
        aria-label={title + " override"}
        rows={2}
        defaultValue={
          Array.isArray(value) ? (value as string[]).join("\n") : ""
        }
      />
    );
  }
  if (fieldKey === "ruleOverrides") {
    return (
      <RuleOverridesEditor
        name={fieldKey}
        initial={
          value && typeof value === "object" && !Array.isArray(value)
            ? (value as Record<string, string>)
            : {}
        }
        curatedRules={curatedRules}
        customRules={customRules}
        changed={changed}
      />
    );
  }
  if (fieldKey === "rules") {
    return (
      <PolicyRows
        name="rules"
        initial={Array.isArray(value) ? (value as string[]) : []}
        changed={changed}
      />
    );
  }
  if (fieldKey === "secLangRules") {
    return (
      <SecLangEditor
        name={fieldKey}
        title={title}
        initial={Array.isArray(value) ? (value as string[]) : []}
        changed={changed}
      />
    );
  }
  if (fieldKey === "wafExceptions") {
    return (
      <WAFExceptionsEditor
        name={fieldKey}
        initial={Array.isArray(value) ? (value as WAFException[]) : []}
        changed={changed}
      />
    );
  }
  if (fieldKey === "exclude") {
    const customRuleIds = customRules
      .map((line) => line.split(":")[0])
      .filter(Boolean);
    const ruleOptions = [...curatedRules.map((r) => r.id), ...customRuleIds];
    if (useStructuredExclude) {
      return (
        <ExclusionBuilder
          initial={Array.isArray(value) ? (value as string[]) : []}
          ruleOptions={ruleOptions}
          changed={changed}
        />
      );
    }
    return (
      <textarea
        name={fieldKey}
        aria-label={title + " override"}
        rows={2}
        defaultValue={
          Array.isArray(value) ? (value as string[]).join("\n") : ""
        }
      />
    );
  }
  if (fieldKey === "disabledRules") {
    return (
      <textarea
        name={fieldKey}
        aria-label={title + " override"}
        rows={2}
        defaultValue={
          Array.isArray(value) ? (value as string[]).join("\n") : ""
        }
      />
    );
  }
  const range = wafNumericLimits[fieldKey];
  return (
    <input
      aria-label={title + " override"}
      name={fieldKey}
      type="number"
      defaultValue={Number(value ?? 0)}
      min={range?.[0]}
      max={range?.[1]}
      required
    />
  );
}
