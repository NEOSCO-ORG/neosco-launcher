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
    (name === "rules" && rows.length >= 16) ||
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
