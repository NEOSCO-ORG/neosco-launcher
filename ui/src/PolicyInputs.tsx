import { useState } from "react";
import { Plus, X } from "lucide-react";
import { useAccessibleDescription } from "./shared";

const names = new Intl.DisplayNames(["en"], { type: "region" });
// The engine also accepts historical codes. Never silently change an
// existing policy to the region today's locale data associates with a code.
function currentRegion(code: string) {
  try {
    return new Intl.Locale("und-" + code).region === code;
  } catch {
    return false;
  }
}
function country(code: string) {
  return currentRegion(code)
    ? (names.of(code) ?? code)
    : code + " (legacy code)";
}
function countrySearch(value: string) {
  return value
    .trim()
    .normalize("NFD")
    .replace(/\p{Mark}/gu, "")
    .toLowerCase();
}
export function countryList(values: string[]) {
  return values.map(country).join(", ") || "No countries selected";
}

type Choices = {
  name: string;
  title: string;
  initial: string[];
  changed: () => void;
};

export function Countries({
  name,
  title,
  initial,
  options,
  changed,
}: Choices & { options: string[] }) {
  const [search, filter] = useState("");
  const [selected, set] = useState(initial);
  const summaryDescription = useAccessibleDescription();
  const [countries] = useState(() =>
    [...new Set([...options.filter(currentRegion), ...initial])]
      .map((code) => {
        const label = country(code);
        return { code, label, search: countrySearch(label) };
      })
      .sort((a, b) => a.label.localeCompare(b.label, "en")),
  );
  const q = countrySearch(search);
  const visible = countries.filter(
    ({ code, search }) => code.toLowerCase() === q || search.includes(q),
  );
  function toggle(code: string) {
    set(
      selected.includes(code)
        ? selected.filter((c) => c !== code)
        : [...selected, code],
    );
    changed();
  }
  return (
    <div className="country-picker">
      <input type="hidden" name={name} value={selected.join("\n")} />
      <div className="selected-tags">
        {selected.map((code) => (
          <button
            type="button"
            key={code}
            aria-label={"Remove " + country(code) + " from " + title}
            onClick={() => toggle(code)}
          >
            {country(code)} <X size={13} />
          </button>
        ))}
      </div>
      <label>
        Find a country{" "}
        <span className="sr-only">for {title.toLowerCase()}</span>
        <input
          type="search"
          {...summaryDescription.controlProps}
          value={search}
          autoComplete="off"
          placeholder="Country name or code"
          onKeyDown={(e) => {
            if (e.key === "Enter") e.preventDefault();
          }}
          onChange={(e) => filter(e.target.value)}
        />
      </label>
      <div
        className="country-options"
        role="group"
        aria-label={title + " selection"}
      >
        {visible.map(({ code, label }) => (
          <label className="toggle" key={code}>
            <input
              type="checkbox"
              checked={selected.includes(code)}
              onChange={() => toggle(code)}
            />
            {label} <code>{code}</code>
          </label>
        ))}
        {!visible.length && (
          <span role="status">
            No matches. Check the name or try a two-letter code.
          </span>
        )}
      </div>
      <small {...summaryDescription.descriptionProps}>
        {selected.length} selected · {visible.length} shown
      </small>
    </div>
  );
}

const methods = [
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "CONNECT",
  "TRACE",
];
export function MethodChoices({ name, initial, changed }: Choices) {
  const [custom, setCustom] = useState(
    initial.filter((m) => !methods.includes(m)),
  );
  const [selected, set] = useState(initial);
  const [entry, type] = useState("");
  const value = entry.toUpperCase().trim();
  const add = () => {
    if (!/^[A-Z]{1,20}$/.test(value)) return;
    if (!methods.includes(value) && !custom.includes(value))
      setCustom([...custom, value]);
    if (!selected.includes(value)) set([...selected, value]);
    type("");
    changed();
  };
  return (
    <>
      <input type="hidden" name={name} value={selected.join("\n")} />
      <div className="method-choices">
        {[...methods, ...custom].map((method) => (
          <label className="toggle" key={method}>
            <input
              type="checkbox"
              checked={selected.includes(method)}
              onChange={(e) =>
                set(
                  e.target.checked
                    ? [...selected, method]
                    : selected.filter((v) => v !== method),
                )
              }
            />
            {method}
          </label>
        ))}
      </div>
      <div className="custom-method">
        <input
          aria-label="Custom HTTP method"
          placeholder="Other method"
          pattern="^$"
          title="Choose Add method or clear this field before previewing."
          maxLength={20}
          value={entry}
          onChange={(e) => type(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              add();
            }
          }}
        />
        <button
          type="button"
          disabled={!/^[A-Z]{1,20}$/.test(value)}
          onClick={add}
        >
          Add method
        </button>
      </div>
      {entry && (
        <small>Use letters only and choose Add method to include it.</small>
      )}
    </>
  );
}
export function MethodOptions() {
  return (
    <datalist id="request-methods">
      {methods.map((m) => (
        <option key={m} value={m} />
      ))}
    </datalist>
  );
}

const botLabels: Record<string, string> = {
  googlebot: "Googlebot",
  bingbot: "Bingbot",
  applebot: "Applebot",
  duckduckbot: "DuckDuckBot",
  uptimerobot: "UptimeRobot",
};
export function botList(values: string[]) {
  return (
    values.map((v) => botLabels[v] ?? v).join(", ") || "No crawlers selected"
  );
}
export function BotChoices({
  name,
  initial,
  options,
  changed,
}: Choices & { options: string[] }) {
  const [selected, set] = useState(initial);
  const choices = [...new Set([...options, ...initial])];
  return (
    <>
      <input type="hidden" name={name} value={selected.join("\n")} />
      <div className="method-choices">
        {choices.map((cls) => (
          <label className="toggle" key={cls}>
            <input
              type="checkbox"
              checked={selected.includes(cls)}
              onChange={(e) => {
                set(
                  e.target.checked
                    ? [...selected, cls]
                    : selected.filter((v) => v !== cls),
                );
                changed();
              }}
            />
            {botLabels[cls] ?? cls}
          </label>
        ))}
      </div>
    </>
  );
}

type RuleType = "paths" | "allowedPaths" | "pathLimits" | "rules";
const description = {
  paths: "denied path",
  allowedPaths: "allowed path",
  pathLimits: "path limit",
  rules: "firewall rule",
};
function parseRule(name: RuleType, line: string) {
  if (name === "pathLimits") {
    const space = line.indexOf(" ");
    return {
      first: "",
      second: space < 0 ? "" : line.slice(0, space),
      text: line.slice(space + 1),
    };
  }
  if (name === "rules") {
    const [first, second, ...text] = line.split(":");
    return { first, second: second ?? "", text: text.join(":") };
  }
  const colon = line.indexOf(":");
  const [verb, kind] = line.slice(0, colon).split(" ");
  return {
    first: kind ? verb : "",
    second: kind || verb || "prefix",
    text: line.slice(colon + 1),
  };
}
function encodeRule(name: RuleType, row: ReturnType<typeof parseRule>) {
  if (name === "pathLimits") return row.second + " " + row.text;
  if (name === "rules") return row.first + ":" + row.second + ":" + row.text;
  return (row.first ? row.first + " " : "") + row.second + ":" + row.text;
}

export function PolicyRows({
  name,
  initial,
  changed,
}: Omit<Choices, "title" | "name"> & { name: RuleType }) {
  const [rows, setRows] = useState(() =>
    initial.map((line) => parseRule(name, line)),
  );
  const label = description[name];
  const full =
    (name === "rules" && rows.length >= 64) ||
    (name === "pathLimits" && rows.length >= 64);
  return (
    <>
      <input
        type="hidden"
        name={name}
        value={rows.map((row) => encodeRule(name, row)).join("\n")}
      />
      {rows.map((row, i) => {
        const change = (patch: Partial<typeof row>) =>
          setRows(
            rows.map((r, index) => (index === i ? { ...r, ...patch } : r)),
          );
        const paths = name === "paths" || name === "allowedPaths";
        return (
          <div className="rule-row" key={i}>
            {paths ? (
              <>
                <label>
                  Method
                  <input
                    list="request-methods"
                    placeholder="Any"
                    pattern="[A-Z]{1,20}"
                    maxLength={20}
                    value={row.first}
                    onChange={(e) =>
                      change({ first: e.target.value.toUpperCase() })
                    }
                  />
                </label>
                <label>
                  Match
                  <select
                    value={row.second}
                    onChange={(e) => change({ second: e.target.value })}
                  >
                    <option value="prefix">Starts with</option>
                    <option value="glob">Wildcard</option>
                    <option value="regex">Regular expression</option>
                  </select>
                </label>
              </>
            ) : name === "rules" ? (
              <>
                <label>
                  Rule name
                  <input
                    required
                    value={row.first}
                    pattern="[a-z][a-z0-9\-]{0,31}"
                    placeholder="rule-name"
                    onChange={(e) => change({ first: e.target.value })}
                  />
                </label>
                <label>
                  Score
                  <input
                    type="number"
                    required
                    min={1}
                    max={100}
                    value={row.second}
                    onChange={(e) => change({ second: e.target.value })}
                  />
                </label>
              </>
            ) : (
              <label>
                Requests per minute
                <input
                  type="number"
                  required
                  min={1}
                  max={1000000}
                  value={row.second}
                  onChange={(e) => change({ second: e.target.value })}
                />
              </label>
            )}
            <label className="rule-value">
              {name === "rules" || row.second === "regex"
                ? "Expression"
                : "Path"}
              <input
                value={row.text}
                required
                maxLength={256}
                pattern={
                  name === "rules" || row.second === "regex" ? undefined : "/.*"
                }
                placeholder={
                  name === "rules"
                    ? "Regular expression"
                    : row.second === "glob"
                      ? "/files/*"
                      : row.second === "regex"
                        ? "^/files/"
                        : "/login"
                }
                onChange={(e) => change({ text: e.target.value })}
              />
            </label>
            <button
              type="button"
              aria-label={"Remove " + label + " " + (i + 1)}
              onClick={() => {
                setRows(rows.filter((_, j) => i !== j));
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
        disabled={full}
        onClick={() => {
          setRows([...rows, parseRule(name, "")]);
          changed();
        }}
      >
        <Plus size={14} />
        Add {label}
      </button>
    </>
  );
}

export type CuratedRule = {
  id: string;
  score: number;
  description: string;
  pattern: string;
};

export type RateRule = {
  id?: string;
  pathPrefix?: string;
  methods?: string[];
  rate: number;
  burst?: number;
  windowSeconds?: number;
  keyBy?: string;
  action?: string;
};

export type WAFException = {
  id?: string;
  paths?: string[];
  methods?: string[];
  ruleIds?: string[];
  params?: string[];
  headers?: string[];
  sources?: string[];
};

export function formatRateRule(rule: RateRule, index = 0) {
  const label = rule.id || `rule-${index + 1}`;
  const prefix = rule.pathPrefix || "/";
  const methods = rule.methods?.length ? `${rule.methods.join("/")} ` : "";
  const window = rule.windowSeconds || 60;
  const burst = rule.burst || rule.rate;
  const keyBy = rule.keyBy || "ip";
  const action = rule.action || "block";
  return `${label}: ${methods}${prefix} · ${rule.rate}/${window}s (burst ${burst}, by ${keyBy}, ${action})`;
}

export function formatRateRules(rules: RateRule[]) {
  if (rules.length === 0) return "No rate rules";
  return rules.map((r, i) => formatRateRule(r, i)).join("; ");
}

export function formatRuleOverrides(overrides: Record<string, string>) {
  const entries = Object.entries(overrides);
  if (entries.length === 0) return "No overrides";
  return entries.map(([id, mode]) => `${id}: ${mode}`).join(", ");
}

export function formatWAFExceptions(exceptions: WAFException[]) {
  if (exceptions.length === 0) return "No exceptions";
  return exceptions
    .map((ex, i) => {
      const label = ex.id || `exception-${i + 1}`;
      const parts = [
        ex.methods?.length ? ex.methods.join("/") : "",
        ex.paths?.length ? ex.paths.join(", ") : "",
        ex.ruleIds?.length ? "rules: " + ex.ruleIds.join(", ") : "",
        ex.params?.length ? "params: " + ex.params.join(", ") : "",
        ex.headers?.length ? "headers: " + ex.headers.join(", ") : "",
        ex.sources?.length ? "sources: " + ex.sources.join(", ") : "",
      ].filter(Boolean);
      return parts.length ? `${label} (${parts.join(" · ")})` : label;
    })
    .join("; ");
}

export function RuleOverridesEditor({
  name,
  initial,
  curatedRules,
  customRules,
  changed,
}: {
  name: string;
  initial: Record<string, string>;
  curatedRules: CuratedRule[];
  customRules: string[];
  changed: () => void;
}) {
  const [overrides, setOverrides] = useState<Record<string, string>>(() => ({
    ...initial,
  }));
  const [filter, setFilter] = useState("");
  const parsedCustom = customRules
    .map((line) => line.split(":")[0]?.trim())
    .filter((id): id is string => !!id);
  const knownIds = new Set([...curatedRules.map((r) => r.id), ...parsedCustom]);
  const extraIds = Object.keys(overrides).filter((id) => !knownIds.has(id));
  const rows: { id: string; source: string; description?: string }[] = [
    ...curatedRules.map((r) => ({
      id: r.id,
      source: `Curated (+${r.score})`,
      description: r.description,
    })),
    ...parsedCustom
      .filter((id) => !curatedRules.some((r) => r.id === id))
      .map((id) => ({ id, source: "Custom" })),
    ...extraIds.map((id) => ({ id, source: "Override" })),
  ];
  const query = filter.trim().toLowerCase();
  const visibleRows = query
    ? rows.filter(
        (row) =>
          row.id.toLowerCase().includes(query) ||
          row.source.toLowerCase().includes(query) ||
          (row.description?.toLowerCase().includes(query) ?? false),
      )
    : rows;
  const update = (id: string, mode: string) => {
    const next = { ...overrides };
    if (!mode) {
      delete next[id];
    } else {
      next[id] = mode;
    }
    setOverrides(next);
    changed();
  };
  return (
    <div className="results summary-table">
      <input type="hidden" name={name} value={JSON.stringify(overrides)} />
      {rows.length > 6 && (
        <div className="rule-filter-bar">
          <input
            type="search"
            aria-label="Filter rule overrides"
            placeholder="Filter rules by ID..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.preventDefault();
            }}
          />
          <small>
            Showing {visibleRows.length} of {rows.length} rules
          </small>
        </div>
      )}
      <table>
        <thead>
          <tr>
            <th>Rule</th>
            <th>Mode</th>
          </tr>
        </thead>
        <tbody>
          {visibleRows.map((row) => (
            <tr key={row.id}>
              <th scope="row">
                <code>{row.id}</code>
                <div>
                  <small>{row.source}</small>
                </div>
              </th>
              <td data-label="Mode">
                <select
                  aria-label={`Override mode for ${row.id}`}
                  value={overrides[row.id] ?? ""}
                  onChange={(e) => update(row.id, e.target.value)}
                >
                  <option value="">Inherit</option>
                  <option value="off">Off</option>
                  <option value="detect">Detect</option>
                  <option value="challenge">Challenge</option>
                  <option value="block">Block</option>
                </select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

type ExceptionDraft = {
  id: string;
  methods: string;
  paths: string;
  ruleIds: string;
  params: string;
  headers: string;
  sources: string;
};

function toDraft(ex: WAFException): ExceptionDraft {
  return {
    id: ex.id ?? "",
    methods: (ex.methods ?? []).join(", "),
    paths: (ex.paths ?? []).join(", "),
    ruleIds: (ex.ruleIds ?? []).join(", "),
    params: (ex.params ?? []).join(", "),
    headers: (ex.headers ?? []).join(", "),
    sources: (ex.sources ?? []).join(", "),
  };
}

function splitTokens(raw: string, upper = false): string[] {
  return raw
    .split(/[,\n]/)
    .map((s) => (upper ? s.trim().toUpperCase() : s.trim()))
    .filter(Boolean);
}

function fromDraft(draft: ExceptionDraft): WAFException {
  const out: WAFException = {};
  const id = draft.id.trim();
  if (id) out.id = id;
  const methods = splitTokens(draft.methods, true);
  if (methods.length) out.methods = methods;
  const paths = splitTokens(draft.paths);
  if (paths.length) out.paths = paths;
  const ruleIds = splitTokens(draft.ruleIds);
  if (ruleIds.length) out.ruleIds = ruleIds;
  const params = splitTokens(draft.params);
  if (params.length) out.params = params;
  const headers = splitTokens(draft.headers);
  if (headers.length) out.headers = headers;
  const sources = splitTokens(draft.sources);
  if (sources.length) out.sources = sources;
  return out;
}

export function WAFExceptionsEditor({
  name,
  initial,
  changed,
}: {
  name: string;
  initial: WAFException[];
  changed: () => void;
}) {
  const [rows, setRows] = useState<ExceptionDraft[]>(() =>
    initial.map(toDraft),
  );
  const encoded = rows.map(fromDraft);
  return (
    <>
      <input type="hidden" name={name} value={JSON.stringify(encoded)} />
      {rows.map((row, i) => {
        const update = (patch: Partial<ExceptionDraft>) => {
          setRows(
            rows.map((r, index) => (index === i ? { ...r, ...patch } : r)),
          );
          changed();
        };
        return (
          <div className="rule-row" key={i}>
            <label>
              Exception ID
              <input
                value={row.id}
                pattern="[a-z][a-z0-9\-]{0,31}"
                placeholder="Optional (e.g. editorial-body)"
                onChange={(e) => update({ id: e.target.value })}
              />
            </label>
            <label>
              HTTP methods
              <input
                value={row.methods}
                placeholder="Any (e.g. POST, PUT)"
                onChange={(e) => update({ methods: e.target.value })}
              />
            </label>
            <label className="rule-value">
              Path matchers
              <input
                value={row.paths}
                placeholder="Exact /path, prefix:/api/, glob:/api/posts/*, regex:^/api/"
                onChange={(e) => update({ paths: e.target.value })}
              />
            </label>
            <label>
              Rule IDs
              <input
                value={row.ruleIds}
                placeholder="Any (e.g. script-element)"
                onChange={(e) => update({ ruleIds: e.target.value })}
              />
            </label>
            <label>
              Parameters
              <input
                value={row.params}
                placeholder="Query, form, or JSON field names"
                onChange={(e) => update({ params: e.target.value })}
              />
            </label>
            <label>
              Headers
              <input
                value={row.headers}
                placeholder="Header names (e.g. X-Custom)"
                onChange={(e) => update({ headers: e.target.value })}
              />
            </label>
            <label>
              Source IPs / CIDRs
              <input
                value={row.sources}
                placeholder="Any (e.g. 10.0.0.0/8)"
                onChange={(e) => update({ sources: e.target.value })}
              />
            </label>
            <button
              type="button"
              aria-label={"Remove WAF exception " + (i + 1)}
              onClick={() => {
                setRows(rows.filter((_, j) => i !== j));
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
        disabled={rows.length >= 64}
        onClick={() => {
          setRows([
            ...rows,
            {
              id: "",
              methods: "",
              paths: "",
              ruleIds: "",
              params: "",
              headers: "",
              sources: "",
            },
          ]);
          changed();
        }}
      >
        <Plus size={14} />
        Add WAF exception
      </button>
    </>
  );
}

export type WAFCategoryOption = {
  id: string;
  name: string;
  description?: string;
};

export function WAFCategoryChoices({
  name,
  initial,
  options,
  changed,
}: {
  name: string;
  initial: string[];
  options: WAFCategoryOption[];
  changed: () => void;
}) {
  const [selected, set] = useState(initial);
  const items: WAFCategoryOption[] = [
    ...options,
    ...initial
      .filter((id) => !options.some((o) => o.id === id))
      .map((id) => ({ id, name: id })),
  ];
  return (
    <>
      <input type="hidden" name={name} value={selected.join("\n")} />
      <div
        role="group"
        aria-label="Managed WAF rule categories"
        className="waf-category-grid"
      >
        {items.map((cat) => (
          <label className="toggle" key={cat.id} title={cat.description}>
            <input
              type="checkbox"
              checked={selected.includes(cat.id)}
              onChange={(e) => {
                set(
                  e.target.checked
                    ? [...selected, cat.id]
                    : selected.filter((v) => v !== cat.id),
                );
                changed();
              }}
            />
            <span>
              {cat.name} <code className="nowrap">{cat.id}</code>
            </span>
          </label>
        ))}
      </div>
    </>
  );
}

const allowedSecLangDirectives = new Set([
  "secrule",
  "secruleremovebyid",
  "secruleupdatetargetbyid",
]);
const forbiddenSecLangOperators =
  /(?:^|[\s"!])@(?:inspectfile|pmfromfile|pmf|ipmatchfromfile|geolookup|rbl|fuzzyhash)(?:[\s"']|$)/i;
const forbiddenSecLangActions =
  /(?:^|[\s,"'])(?:ctl\s*:\s*(?:ruleengine|auditengine|auditlogparts|debugloglevel)|exec\s*:|setenv\s*:|pause\s*:)/i;

function parseSecLangInput(raw: string): { lines: string[]; issues: string[] } {
  const rawLines = raw.replace(/\r\n/g, "\n").split("\n");
  const lines: string[] = [];
  const issues: string[] = [];
  let buf = "";
  let continuing = false;
  for (const line of rawLines) {
    const trimmed = line.trim();
    if (!continuing && (!trimmed || trimmed.startsWith("#"))) continue;
    if (trimmed.endsWith("\\")) {
      const part = trimmed.slice(0, -1).trim();
      buf = buf && part ? buf + " " + part : buf + part;
      continuing = true;
      continue;
    }
    buf = buf && trimmed ? buf + " " + trimmed : buf + trimmed;
    continuing = false;
    if (buf) {
      lines.push(buf);
      buf = "";
    }
  }
  if (continuing) {
    issues.push("Unterminated line continuation (\\) in SecLang directive.");
  }
  if (lines.length > 64) {
    issues.push("At most 64 SecLang directives are allowed.");
  }
  for (const line of lines) {
    const directive = line.split(/\s+/, 1)[0] ?? "";
    if (!allowedSecLangDirectives.has(directive.toLowerCase())) {
      issues.push(
        `Directive "${directive}" is not allowed. Use SecRule, SecRuleRemoveById, or SecRuleUpdateTargetById.`,
      );
      break;
    }
    if (forbiddenSecLangOperators.test(line)) {
      issues.push(
        "File or external lookup operators (such as @inspectFile) are not allowed.",
      );
      break;
    }
    if (forbiddenSecLangActions.test(line)) {
      issues.push(
        "Engine override or external execution actions (such as ctl:ruleEngine) are not allowed.",
      );
      break;
    }
  }
  return { lines, issues };
}

export function SecLangEditor({ name, title, initial, changed }: Choices) {
  const [text, setText] = useState(() => initial.join("\n"));
  const summaryDescription = useAccessibleDescription();
  const parsed = parseSecLangInput(text);
  return (
    <div className="seclang-editor">
      <input type="hidden" name={name} value={parsed.lines.join("\n")} />
      <textarea
        aria-label={title + " override"}
        {...summaryDescription.controlProps}
        rows={5}
        spellCheck={false}
        className="mono"
        placeholder={
          'SecRule REQUEST_HEADERS:User-Agent "@contains bad-bot" "id:10001,phase:1,deny,status:403,t:none,t:lowercase"'
        }
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          changed();
        }}
      />
      <small {...summaryDescription.descriptionProps}>
        {parsed.lines.length} of 64 directives · Click Preview rules to run full
        Coraza compile validation.
      </small>
      {parsed.issues.length > 0 && <p role="alert">{parsed.issues[0]}</p>}
    </div>
  );
}
