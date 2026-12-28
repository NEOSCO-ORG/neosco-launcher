import {
  Countries,
  MethodChoices,
  MethodOptions,
  PolicyRows,
  WAFCategoryChoices,
  SecLangEditor,
  countryList,
} from "./PolicyInputs";
import { NetworkList } from "./NetworkList";
import { Analytics } from "./Analytics";
import { ErrorPages } from "./ErrorPages";
import { Blocklist } from "./Blocklist";
import { LiveTraffic } from "./LiveTraffic";
import { WafEditor, type TrafficView } from "./WafEditor";
import { useDraft } from "./drafts";
import { useState, useRef, useLayoutEffect } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { queries, api, ApiError, type Session, type Environment } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import {
  Feedback,
  JumpTo,
  QueryState,
  SectionNav,
  StatusRegion,
  type SectionNavItem,
} from "./shared";
import { navigateRoute, routeURL, useLauncherRoute } from "./navigation";

type Scope = { environment: string; app: string };
const fields = {
  stages: [
    "Evaluation order",
    "First rejection wins. A rate check consumes quota even if a later stage denies the request. Proxy, size, concurrency and ban checks stay fixed.",
  ],
  alwaysAllow: [
    "Global address exceptions",
    "Bypass temporary bans and all six editable stages on every application. Enter only trusted IPs or CIDRs, one per line. Application authentication and maintenance still apply.",
  ],
  waf: [
    "WAF mode",
    "Detect records matches without blocking requests. Block rejects scores at or above the threshold.",
  ],
  banAfter: [
    "Automatic ban threshold",
    "Zero disables bans. Set a count of WAF blocks from one address in one minute to ban it on this application only.",
  ],
  banMinutes: [
    "Initial ban minutes",
    "From 1 to 1,440 minutes. Repeat bans within a day increase in duration.",
  ],
  threshold: [
    "WAF threshold",
    "Combined score from 1 to 100. Each rule contributes once.",
  ],
  wafParanoia: [
    "WAF paranoia level",
    "Level 1 enables core OWASP signatures with the lowest false positives. Levels 2 to 4 add progressively stricter rules.",
  ],
  wafCategories: [
    "Managed WAF rule categories",
    "Select the OWASP rule categories to evaluate locally from the active signature bundle.",
  ],
  wafDisabledRules: [
    "Disabled curated rule IDs",
    "One rule ID per line to disable individual curated rules from the active signature bundle.",
  ],
  disabledRules: [
    "Disabled curated rules",
    "Built-in curated rules disabled at this scope.",
  ],
  rules: [
    "Custom WAF rules",
    "Up to 64 custom rules. Each matching expression contributes its score once. Use unique lowercase names.",
  ],
  secLangRules: [
    "SecLang WAF rules",
    "Up to 64 ModSecurity/Coraza directives (SecRule, SecRuleRemoveById, SecRuleUpdateTargetById). File access and engine-mode directives are blocked.",
  ],
  exclude: [
    "WAF exclusions",
    "Exact application paths or rule-id:/path exclusions, one per line. Other access checks still apply.",
  ],
  trusted: [
    "Trusted proxies",
    "Addresses or CIDRs. Only these peers can supply X-Forwarded-For.",
  ],
  requireProxy: [
    "Require a trusted proxy",
    "Direct connections and missing forwarding headers are rejected.",
  ],
  allow: [
    "Allowed addresses",
    "One IP or CIDR per line. Leave empty to accept all addresses except those denied.",
  ],
  deny: [
    "Denied addresses",
    "One IP or CIDR per line. Denials take precedence.",
  ],
  allowCountries: [
    "Allowed countries",
    "Only these countries can connect. When data is loaded, addresses without a country are also blocked.",
  ],
  denyCountries: [
    "Denied countries",
    "Blocked countries take priority, even when also allowed.",
  ],
  allowedPaths: [
    "Allowed paths",
    "Only matching paths are allowed. Denied paths take priority. Leave the method blank to match all requests.",
  ],
  methods: [
    "Allowed methods",
    "Select the request types to allow. Leave all unchecked to allow every method.",
  ],
  paths: [
    "Denied paths",
    "Paths are relative to the app root. Leave the method blank for all requests.",
  ],
  maintenanceBypass: [
    "Scheduled maintenance exceptions",
    "One IP or CIDR per line. Manual holds and other security policies still apply.",
  ],
  manageCors: [
    "Manage CORS",
    "Use the launcher origin list and remove upstream CORS permissions. Leave disabled to use the application policy.",
  ],
  origins: [
    "Allowed browser origins",
    "One exact HTTP or HTTPS origin per line. Include a nonstandard port if needed. Wildcards and paths are rejected.",
  ],
  browserHeaders: [
    "Browser protection headers",
    "Prevent framing and suppress referrer information.",
  ],
  headerBytes: [
    "Maximum header bytes",
    "256 to 32,768 bytes including the host.",
  ],
  readSeconds: [
    "Body read timeout",
    "From 1 to 3,600 seconds. This limit applies to reading request bodies.",
  ],
  inFlight: [
    "Concurrent requests per application",
    "Zero disables the limit. Each application counts its own active requests.",
  ],
  pathLimits: [
    "Path rate limits",
    "The most specific path applies per address and application, alongside the overall limit.",
  ],
  perMinute: [
    "Requests per minute",
    "Per client address across this scope. Zero disables the limit.",
  ],
  urlBytes: [
    "Maximum URL bytes",
    "128 to 32,768 bytes including the query string.",
  ],
  bodyBytes: [
    "Maximum body bytes",
    "Zero disables the limit. A positive limit requires a known body length.",
  ],
};
type Key = keyof typeof fields;
const groups: { title: string; keys: Key[] }[] = [
  {
    title: "Who can connect",
    keys: [
      "allowCountries",
      "denyCountries",
      "allow",
      "deny",
      "maintenanceBypass",
      "alwaysAllow",
    ],
  },
  {
    title: "Paths and request methods",
    keys: ["allowedPaths", "paths", "methods"],
  },
  {
    title: "Traffic limits",
    keys: [
      "perMinute",
      "pathLimits",
      "inFlight",
      "readSeconds",
      "urlBytes",
      "headerBytes",
      "bodyBytes",
    ],
  },
  {
    title: "Web application firewall (WAF)",
    keys: [
      "waf",
      "wafParanoia",
      "threshold",
      "wafCategories",
      "wafDisabledRules",
      "rules",
      "secLangRules",
      "exclude",
      "banAfter",
      "banMinutes",
    ],
  },
  {
    title: "Browser and proxy settings",
    keys: [
      "browserHeaders",
      "manageCors",
      "origins",
      "trusted",
      "requireProxy",
    ],
  },
  { title: "Rule priority", keys: ["stages"] },
];
const limits: Partial<Record<Key, [number, number]>> = {
  banAfter: [0, 10000],
  banMinutes: [1, 1440],
  threshold: [1, 100],
  wafParanoia: [1, 4],
  inFlight: [0, 65536],
  headerBytes: [256, 32768],
  readSeconds: [1, 3600],
  perMinute: [0, 1000000],
  urlBytes: [128, 32768],
  bodyBytes: [0, 2 ** 40],
};
function settingText(key: Key, value: Value) {
  if (
    (key === "allowCountries" || key === "denyCountries") &&
    Array.isArray(value)
  )
    return countryList(value);
  return display(value);
}
type Value = string | string[] | number | boolean;
type View = TrafficView;
type PolicyFieldDiff = {
  field: string;
  before?: unknown;
  after?: unknown;
  beforeInherited?: boolean;
  afterInherited?: boolean;
};
type PolicyRevisionEntry = {
  id: number;
  scope: string;
  version: number;
  actor: string;
  createdAt: string;
  action: "save" | "rollback";
  restoredFrom?: number;
  previousSettings: Record<string, unknown>;
  settings: Record<string, unknown>;
  diff: PolicyFieldDiff[];
};
type PolicyRevisionList = {
  scope: string;
  revision: string;
  revisions: PolicyRevisionEntry[];
};
type RollbackView = {
  targetVersion: number;
  target: PolicyRevisionEntry;
  diff: PolicyFieldDiff[];
  view: View;
  applied?: PolicyRevisionEntry;
};
function fieldLabel(field: string): string {
  return field in fields ? fields[field as Key][0] : field;
}
function formatDiffValue(
  field: string,
  value: unknown,
  inherited?: boolean,
): string {
  if (inherited) return "Inherited";
  if (field in fields) return settingText(field as Key, value as Value);
  if (Array.isArray(value)) return value.join(", ") || "No entries";
  if (typeof value === "boolean") return value ? "Enabled" : "Disabled";
  if (typeof value === "number") return value.toLocaleString();
  if (typeof value === "string") return value || "Empty";
  return JSON.stringify(value);
}
function formatRevisionTime(raw: string): string {
  const iso = raw.includes("T") ? raw : raw.replace(" ", "T") + "Z";
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? raw : parsed.toLocaleString();
}
type Props = { session: Session; environments: Environment[] };
function inspect(session: Session, scope: Scope) {
  return api<View>("traffic", { action: "inspect", ...scope }, session.csrf);
}
function display(v: Value) {
  return Array.isArray(v)
    ? v.join(", ") || "No entries"
    : typeof v === "boolean"
      ? v
        ? "Enabled"
        : "Disabled"
      : v.toLocaleString();
}

function Editor({
  session,
  scope,
  current,
  update,
}: {
  session: Session;
  scope: Scope;
  current: View;
  update: (view: View) => void;
}) {
  const cache = useDraft<{
    settings: View["settings"];
    revision: string;
    sample: Record<string, string>;
  }>("policy", scope.environment, scope.app);
  const [restored, restore] = useState(() => cache.read());
  const [dirty, markDirty] = useState(!!restored);
  const [confirmed, confirmBlock] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const [enabled, set] = useState<Partial<Record<Key, boolean>>>(() =>
    Object.fromEntries(
      Object.keys(restored?.settings ?? current.settings).map((key) => [
        key,
        true,
      ]),
    ),
  );
  const [draft, stage] = useState<{
    settings: View["settings"];
    sample: Record<string, string>;
    view: View;
  }>();
  const [saved, mark] = useState(false);
  const [baseRevision, setBaseRevision] = useState(
    restored?.revision ?? current.revision,
  );
  const [resetId, reset] = useState(0);
  const stale = baseRevision !== current.revision;
  const allowedCountries = draft?.view.effective.allowCountries;
  const deniedCountries = draft?.view.effective.denyCountries;
  const conflicts =
    Array.isArray(allowedCountries) && Array.isArray(deniedCountries)
      ? allowedCountries.filter((code) => deniedCountries.includes(code))
      : [];
  const blocksAll =
    Array.isArray(allowedCountries) &&
    allowedCountries.length > 0 &&
    conflicts.length === allowedCountries.length;
  const [liveConflict, warn] = useState<string[]>([]);
  // Child editors encode their committed rows in hidden inputs.
  useLayoutEffect(() => {
    if (
      !dirty ||
      stale ||
      !formRef.current ||
      formRef.current.querySelector("fieldset:disabled")
    )
      return;
    const form = new FormData(formRef.current);
    const settings: View["settings"] = {};
    for (const key of Object.keys(fields) as Key[]) {
      if (!enabled[key]) continue;
      const raw = String(form.get(key) ?? "");
      const initial = current.effective[key];
      settings[key] = Array.isArray(initial)
        ? raw.split("\n").filter(Boolean)
        : typeof initial === "boolean"
          ? form.has(key)
          : typeof initial === "number"
            ? raw.trim() !== "" && Number.isFinite(Number(raw))
              ? Number(raw)
              : initial
            : raw;
    }
    const sample = Object.fromEntries(
      [
        "method",
        "path",
        "query",
        "headers",
        "cookies",
        "body",
        "address",
        "forwarded",
      ].map((k) => [k, String(form.get(k) ?? "")]),
    );
    cache.write({ revision: baseRevision, settings, sample });
    const allow = enabled.allowCountries
      ? settings.allowCountries
      : current.inherited.allowCountries;
    const deny = enabled.denyCountries
      ? settings.denyCountries
      : current.inherited.denyCountries;
    const overlap =
      Array.isArray(allow) && Array.isArray(deny)
        ? allow.filter((code) => deny.includes(code))
        : [];
    if (overlap.join() !== liveConflict.join()) warn(overlap);
  });
  const [, tick] = useState(0);
  function changed() {
    markDirty(true);
    confirmBlock(false);
    tick((n) => n + 1);
    mark(false);
    stage(undefined);
  }
  function applyView(nextView: View) {
    cache.clear();
    restore(undefined);
    markDirty(false);
    warn([]);
    confirmBlock(false);
    stage(undefined);
    mark(false);
    setBaseRevision(nextView.revision);
    set(
      Object.fromEntries(
        Object.keys(nextView.settings).map((key) => [key, true]),
      ),
    );
    reset((n) => n + 1);
    edit.reset();
    update(nextView);
  }
  function reloadPolicy() {
    applyView(current);
  }
  const reload = useMutation({
    mutationFn: () => api("traffic/countries", {}, session.csrf),
    onSuccess: async () => {
      stage(undefined);
      await queries.invalidateQueries({ queryKey: ["traffic"] });
    },
  });
  const reloadWAF = useMutation({
    mutationFn: () => api("traffic/waf-bundle", {}, session.csrf),
    onSuccess: async () => {
      stage(undefined);
      await queries.invalidateQueries({ queryKey: ["traffic"] });
    },
  });
  const edit = useMutation({
    mutationFn: async (form: FormData | null) => {
      if (!form && draft) {
        const result = await api<View>(
          "traffic",
          {
            action: "save",
            ...scope,
            settings: draft.settings,
            revision: draft.view.revision,
          },
          session.csrf,
        );
        stage(undefined);
        cache.clear();
        restore(undefined);
        markDirty(false);
        warn([]);
        confirmBlock(false);
        setBaseRevision(result.revision);
        update(result);
        mark(true);
        await queries.invalidateQueries({ queryKey: ["traffic-revisions"] });
        return;
      }
      if (!form) return;
      const settings: View["settings"] = {};
      if (!enabled.disabledRules && "disabledRules" in current.settings) {
        settings.disabledRules = current.settings.disabledRules;
      }
      for (const key of Object.keys(fields) as Key[]) {
        if (!enabled[key]) continue;
        const raw = String(form.get(key) ?? "").trim();
        const initial = current.effective[key];
        settings[key] = Array.isArray(initial)
          ? raw
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean)
          : typeof initial === "number"
            ? Number(raw)
            : typeof initial === "string"
              ? raw
              : form.has(key);
      }
      const sampleForm = Object.fromEntries(
        [
          "method",
          "path",
          "query",
          "headers",
          "cookies",
          "body",
          "address",
          "forwarded",
        ].map((key) => [key, String(form.get(key) ?? "")]),
      );
      const parsedHeaders: Record<string, string> = {};
      for (const line of sampleForm.headers.split("\n")) {
        const idx = line.indexOf(":");
        if (idx <= 0) continue;
        const name = line.slice(0, idx).trim();
        const val = line.slice(idx + 1).trim();
        if (name) parsedHeaders[name] = val;
      }
      const samplePayload = {
        address: sampleForm.address.trim(),
        forwarded: sampleForm.forwarded.trim(),
        method: sampleForm.method.trim(),
        path: sampleForm.path.trim(),
        ...(sampleForm.query.trim() ? { query: sampleForm.query.trim() } : {}),
        ...(Object.keys(parsedHeaders).length > 0
          ? { headers: parsedHeaders }
          : {}),
        ...(sampleForm.cookies.trim()
          ? { cookies: sampleForm.cookies.trim() }
          : {}),
        ...(sampleForm.body ? { body: sampleForm.body } : {}),
      };
      const view = await api<View>(
        "traffic",
        {
          action: "preview",
          ...scope,
          settings,
          revision: baseRevision,
          sample: samplePayload,
        },
        session.csrf,
      );
      confirmBlock(false);
      stage({ settings, sample: sampleForm, view });
    },
  });
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  return (
    <>
      <form
        className="site"
        ref={formRef}
        onChange={(e) => {
          if (e.target.id !== "ack-country-block") changed();
        }}
        onSubmit={(e) => {
          e.preventDefault();
          edit.mutate(new FormData(e.currentTarget));
        }}
      >
        <h2>Security rules</h2>
        {dirty && (
          <div className="actions">
            <strong>
              Unsaved rules · {scope.app || scope.environment || "Global"}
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
        <p>
          Check a setting to change it here. Uncheck it to use the parent
          setting. Preview the result before applying it.
        </p>
        <JumpTo
          sections={{
            ...Object.fromEntries(
              groups.map(({ title, keys }) => ["rules-" + keys[0], title]),
            ),
            sample: "Try a request",
            history: "Revision history",
          }}
        />
        <div className="release">
          <strong>Local country data</strong>
          <span>
            {current.country.networks
              ? current.country.networks.toLocaleString() +
                (current.country.networks === 1
                  ? " network loaded."
                  : " networks loaded.") +
                (current.country.updatedAt
                  ? " Updated " +
                    new Date(
                      current.country.updatedAt * 1000,
                    ).toLocaleString() +
                    "."
                  : "")
              : "No networks loaded. Country checks are skipped until data is downloaded."}
          </span>
          {current.country.failed && (
            <p role="alert">
              {current.country.error || "Could not update country data."}{" "}
              {current.country.networks
                ? "The previous data remains active."
                : "Country checks are skipped until the next successful download."}
            </p>
          )}
          <small>
            Powered by{" "}
            <a href="https://www.ipdeny.com" target="_blank" rel="noreferrer">
              IPDeny.com
            </a>{" "}
            IP database. Data downloads automatically and refreshes daily; no
            client address leaves the launcher.
          </small>
          {session.global && (
            <div>
              <button
                type="button"
                disabled={reload.isPending || edit.isPending}
                onClick={() => reload.mutate()}
              >
                {reload.isPending
                  ? "Refreshing country data…"
                  : "Refresh country data"}
              </button>
            </div>
          )}
          <Feedback error={reload.error} />
        </div>
        {current.wafBundle && (
          <div className="release">
            <strong>Local WAF signature data</strong>
            <span>
              Bundle {current.wafBundle.version} (
              {current.wafBundle.source === "cached"
                ? "signed local cache"
                : "embedded baseline"}
              ) · {current.wafBundle.rules.toLocaleString()}{" "}
              {current.wafBundle.rules === 1 ? "rule" : "rules"} loaded.
              {current.wafBundle.updatedAt
                ? " Updated " +
                  new Date(
                    current.wafBundle.updatedAt * 1000,
                  ).toLocaleString() +
                  "."
                : current.wafBundle.publishedAt
                  ? " Published " +
                    new Date(current.wafBundle.publishedAt).toLocaleString() +
                    "."
                  : ""}
            </span>
            {current.wafBundle.failed && (
              <p role="alert">
                {current.wafBundle.error || "Could not update WAF rule bundle."}{" "}
                The previous valid bundle remains active.
              </p>
            )}
            <small>
              {current.wafBundle.remoteUrl
                ? `Signed rule bundles are verified with Ed25519 and refreshed daily from ${current.wafBundle.remoteUrl}. All request inspection runs locally; no client IP or request payload leaves the launcher.`
                : "Running offline with the embedded OWASP baseline bundle. All request inspection runs locally with zero external requests."}
            </small>
            {session.global && (
              <div>
                <button
                  type="button"
                  disabled={reloadWAF.isPending || edit.isPending}
                  onClick={() => reloadWAF.mutate()}
                >
                  {reloadWAF.isPending
                    ? "Refreshing WAF signatures…"
                    : "Refresh WAF signatures"}
                </button>
              </div>
            )}
            <Feedback error={reloadWAF.error} />
          </div>
        )}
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
        <div
          key={
            resetId +
            "-" +
            (current.revision === baseRevision ? current.revision : "pending")
          }
          className="policy-groups"
        >
          {groups.map((group) => (
            <fieldset
              id={"rules-" + group.keys[0]}
              tabIndex={-1}
              key={group.title}
              disabled={edit.isPending || stale}
              className="policy-fields"
            >
              <legend>{group.title}</legend>
              {group.keys
                .filter(
                  (key) =>
                    !scope.environment ||
                    !["trusted", "requireProxy", "alwaysAllow"].includes(key),
                )
                .map((key) => {
                  const [title, hint] = fields[key];
                  const value =
                    restored?.settings[key] ?? current.effective[key];
                  return (
                    <div className="release" key={key}>
                      <label className="toggle">
                        <input
                          type="checkbox"
                          checked={!!enabled[key]}
                          onChange={(e) =>
                            set({ ...enabled, [key]: e.target.checked })
                          }
                        />
                        {title}
                      </label>
                      <span>
                        Inherited · {settingText(key, current.inherited[key])}
                      </span>
                      {key in current.settings && (
                        <strong>
                          Active · {settingText(key, current.effective[key])}
                        </strong>
                      )}
                      {(key === "allowCountries" || key === "denyCountries") &&
                        liveConflict.length > 0 && (
                          <strong role="alert">
                            Also on the other list. Blocked —{" "}
                            {countryList(liveConflict)}
                          </strong>
                        )}
                      {enabled[key] && (
                        <>
                          {key === "stages" && Array.isArray(value) ? (
                            <StageOrder initial={value} onChange={changed} />
                          ) : (key === "allowCountries" ||
                              key === "denyCountries") &&
                            Array.isArray(value) &&
                            current.countryOptions ? (
                            <Countries
                              title={title}
                              name={key}
                              initial={value}
                              options={current.countryOptions}
                              changed={changed}
                            />
                          ) : key === "methods" && Array.isArray(value) ? (
                            <MethodChoices
                              title={title}
                              name={key}
                              initial={value}
                              changed={changed}
                            />
                          ) : key === "wafCategories" &&
                            Array.isArray(value) ? (
                            <WAFCategoryChoices
                              name={key}
                              initial={value}
                              options={current.wafCategories ?? []}
                              changed={changed}
                            />
                          ) : key === "wafParanoia" ? (
                            <select
                              name={key}
                              aria-label={title + " override"}
                              defaultValue={String(value)}
                            >
                              <option value="1">
                                1 — Baseline (lowest false positives)
                              </option>
                              <option value="2">2 — Moderate</option>
                              <option value="3">3 — Strict</option>
                              <option value="4">4 — Maximum</option>
                            </select>
                          ) : key === "secLangRules" && Array.isArray(value) ? (
                            <SecLangEditor
                              name={key}
                              title={title}
                              initial={value}
                              changed={changed}
                            />
                          ) : (key === "paths" ||
                              key === "allowedPaths" ||
                              key === "pathLimits" ||
                              key === "rules") &&
                            Array.isArray(value) ? (
                            <PolicyRows
                              name={key}
                              initial={value}
                              changed={changed}
                            />
                          ) : Array.isArray(value) &&
                            [
                              "trusted",
                              "allow",
                              "deny",
                              "alwaysAllow",
                              "maintenanceBypass",
                            ].includes(key) ? (
                            <NetworkList
                              name={key}
                              aria-label={title + " override"}
                              rows={3}
                              defaultValue={value.join("\n")}
                            />
                          ) : Array.isArray(value) ? (
                            <textarea
                              name={key}
                              aria-label={title + " override"}
                              rows={2}
                              defaultValue={value.join("\n")}
                            />
                          ) : typeof current.effective[key] === "string" ? (
                            <select
                              name={key}
                              aria-label={title + " override"}
                              defaultValue={String(value)}
                            >
                              <option value="detect">Detect</option>
                              <option value="block">Block</option>
                              <option value="off">Off</option>
                            </select>
                          ) : typeof current.effective[key] === "boolean" ? (
                            <label className="toggle">
                              <input
                                name={key}
                                type="checkbox"
                                defaultChecked={Boolean(value)}
                              />
                              Enabled
                            </label>
                          ) : (
                            <input
                              aria-label={title + " override"}
                              name={key}
                              type="number"
                              defaultValue={Number(value)}
                              min={limits[key]?.[0]}
                              max={limits[key]?.[1]}
                              required
                            />
                          )}
                          <p className="hint">{hint}</p>
                        </>
                      )}
                    </div>
                  );
                })}
            </fieldset>
          ))}
        </div>
        <h2 id="sample" tabIndex={-1}>
          Try a request
        </h2>
        <p>
          Check admission at this scope without contacting an app or consuming
          rate limits. Child overrides can change the result.
        </p>
        <fieldset
          key={"sample-" + resetId}
          className="policy-fields"
          disabled={edit.isPending || stale}
        >
          <legend className="sr-only">Sample request</legend>
          <label>
            Peer IP
            <input
              name="address"
              defaultValue={restored?.sample.address ?? "192.0.2.10"}
              required
            />
          </label>
          <label>
            Forwarded addresses
            <input
              name="forwarded"
              defaultValue={restored?.sample.forwarded}
              placeholder="Optional"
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
            Query string
            <input
              name="query"
              defaultValue={restored?.sample.query}
              placeholder="Optional, e.g. q=test"
            />
          </label>
          <label>
            Cookies
            <input
              name="cookies"
              defaultValue={restored?.sample.cookies}
              placeholder="Optional, e.g. session=abc"
            />
          </label>
          <label>
            Request headers
            <textarea
              name="headers"
              rows={2}
              defaultValue={restored?.sample.headers}
              placeholder={
                "Optional, one Name: Value per line\nContent-Type: application/json"
              }
            />
          </label>
          <label>
            Request body
            <textarea
              name="body"
              rows={3}
              defaultValue={restored?.sample.body}
              placeholder="Optional request body (up to 128 KB inspected)"
            />
          </label>
        </fieldset>
        <button type="submit" disabled={edit.isPending || stale}>
          Preview rules
        </button>
        <Feedback error={edit.error} />
        <StatusRegion as="p">{saved ? "Policy saved" : null}</StatusRegion>
        {draft && !stale && (
          <section className="release">
            <strong role="status">
              Sample decision · {draft.view.decision}
            </strong>
            {draft.view.matches && draft.view.matches.length > 0 && (
              <span>
                WAF matches · Score {draft.view.score ?? 0} ·{" "}
                {draft.view.matches
                  .map(
                    (m) =>
                      m.id +
                      (m.action ? " (" + m.action + ")" : "") +
                      (m.score ? " +" + m.score : ""),
                  )
                  .join(", ")}
              </span>
            )}
            {draft.view.countryMatch && <span>{draft.view.countryMatch}</span>}
            {draft.view.matchedLimit && (
              <span>Path limit · {draft.view.matchedLimit}</span>
            )}
            {draft.view.warning && <p role="alert">{draft.view.warning}</p>}
            {conflicts.length > 0 && (
              <p role="alert">
                These countries appear on both lists and will be blocked when
                country checks run — {countryList(conflicts)}.
              </p>
            )}
            <strong>Changes at this scope</strong>
            {(Object.keys(fields) as Key[])
              .filter(
                (key) =>
                  JSON.stringify(draft.settings[key]) !==
                  JSON.stringify(current.settings[key]),
              )
              .map((key) => (
                <p key={key}>
                  {fields[key][0]} · {settingText(key, current.effective[key])}{" "}
                  → {settingText(key, draft.view.effective[key])}
                  {draft.settings[key] === undefined && " (inherited)"}
                </p>
              ))}
            <strong>Routes in scope</strong>
            {draft.view.routes.filter((r) => r.app).length === 0 && (
              <span>No applications yet</span>
            )}
            {draft.view.routes
              .filter((r) => r.app)
              .map((r) => (
                <span key={r.environment + "/" + r.app}>
                  {r.environment}/{r.app} · {r.alias} {r.domain}{" "}
                  {r.port ? " · port " + r.port : ""}
                </span>
              ))}
            <details>
              <summary>Proposed effective settings</summary>
              {(Object.keys(fields) as Key[]).map((k) => (
                <p key={k}>
                  {fields[k][0]} · {settingText(k, draft.view.effective[k])}
                </p>
              ))}
            </details>
            <strong>
              Applies to{" "}
              {scope.app
                ? scope.environment + "/" + scope.app
                : scope.environment || "all environments"}
            </strong>
            {conflicts.length > 0 && (
              <p role="alert">
                Denied countries take priority. Blocked —{" "}
                {countryList(conflicts)}
              </p>
            )}
            {blocksAll && (
              <label className="toggle">
                <input
                  id="ack-country-block"
                  type="checkbox"
                  checked={confirmed}
                  onChange={(e) => confirmBlock(e.target.checked)}
                />
                I understand that every allowed country will be blocked when
                country checks run.
              </label>
            )}
            <button
              type="button"
              className="primary"
              disabled={edit.isPending || (blocksAll && !confirmed)}
              onClick={() => edit.mutate(null)}
            >
              Apply policy
            </button>
          </section>
        )}
      </form>
      <PolicyHistory
        session={session}
        scope={scope}
        current={current}
        onApplied={applyView}
        onReload={reloadPolicy}
      />
      <ConfirmDialog
        open={confirmDiscard}
        title="Discard unsaved rules"
        message={`Discard unsaved security rule changes for ${scope.app || scope.environment || "Global"}?`}
        hint="The form will reload the currently active rules for this scope."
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

function PolicyHistory({
  session,
  scope,
  current,
  onApplied,
  onReload,
}: {
  session: Session;
  scope: Scope;
  current: View;
  onApplied: (view: View) => void;
  onReload: () => void;
}) {
  const [rollbackPreview, setRollbackPreview] = useState<RollbackView | null>(
    null,
  );
  const [rollbackMessage, setRollbackMessage] = useState<string | null>(null);
  const params = new URLSearchParams();
  if (scope.environment) params.set("environment", scope.environment);
  if (scope.app) params.set("app", scope.app);
  const queryRoute = params.toString()
    ? "traffic/revisions?" + params.toString()
    : "traffic/revisions";

  const historyQuery = useQuery({
    queryKey: [
      "traffic-revisions",
      session.username,
      scope.environment,
      scope.app,
    ],
    queryFn: () => api<PolicyRevisionList>(queryRoute),
    refetchOnWindowFocus: false,
  });

  const previewRollback = useMutation({
    mutationFn: (version: number) =>
      api<RollbackView>(
        "traffic/rollback",
        {
          action: "preview",
          ...scope,
          version,
          revision: current.revision,
        },
        session.csrf,
      ),
    onSuccess: (result) => {
      setRollbackMessage(null);
      setRollbackPreview(result);
    },
  });

  const applyRollback = useMutation({
    mutationFn: (target: RollbackView) =>
      api<RollbackView>(
        "traffic/rollback",
        {
          action: "apply",
          ...scope,
          version: target.targetVersion,
          revision: target.view.revision,
        },
        session.csrf,
      ),
    onSuccess: async (result) => {
      setRollbackPreview(null);
      onApplied(result.view);
      setRollbackMessage(`Policy rolled back to v${result.targetVersion}`);
      await queries.invalidateQueries({ queryKey: ["traffic-revisions"] });
    },
  });

  const rollbackError = applyRollback.error ?? previewRollback.error;
  const isConflict =
    rollbackError instanceof ApiError && rollbackError.code === "revision";

  return (
    <section id="history" tabIndex={-1} className="site">
      <h2>Revision history</h2>
      <p>
        Saved policy changes for{" "}
        {scope.app
          ? scope.environment + "/" + scope.app
          : scope.environment || "Global"}
        . Inspect field-level diffs and preview any retained revision before
        rolling back.
      </p>
      <StatusRegion as="p">{rollbackMessage}</StatusRegion>
      <Feedback error={rollbackError} />
      {isConflict && (
        <div className="actions">
          <button
            type="button"
            onClick={() => {
              previewRollback.reset();
              applyRollback.reset();
              setRollbackPreview(null);
              void queries.invalidateQueries({ queryKey: ["traffic"] });
              void historyQuery.refetch();
              onReload();
            }}
          >
            Reload rules
          </button>
        </div>
      )}
      {rollbackPreview && (
        <section className="release" aria-label="Rollback preview">
          <strong>
            Rollback preview · Restore v{rollbackPreview.targetVersion}
          </strong>
          {rollbackPreview.view.warning && (
            <p role="alert">{rollbackPreview.view.warning}</p>
          )}
          <strong>Changes from current policy</strong>
          {rollbackPreview.diff.length === 0 ? (
            <span className="hint">
              This revision matches the current active overrides.
            </span>
          ) : (
            rollbackPreview.diff.map((d) => (
              <p key={d.field}>
                {fieldLabel(d.field)} ·{" "}
                {formatDiffValue(d.field, d.before, d.beforeInherited)} →{" "}
                {formatDiffValue(d.field, d.after, d.afterInherited)}
              </p>
            ))
          )}
          <strong>Routes in scope</strong>
          {rollbackPreview.view.routes.filter((r) => r.app).length === 0 ? (
            <span>No applications yet</span>
          ) : (
            rollbackPreview.view.routes
              .filter((r) => r.app)
              .map((r) => (
                <span key={r.environment + "/" + r.app}>
                  {r.environment}/{r.app} · {r.alias} {r.domain}
                  {r.port ? " · port " + r.port : ""}
                </span>
              ))
          )}
          <div className="actions">
            <button
              type="button"
              className="primary"
              disabled={applyRollback.isPending}
              onClick={() => applyRollback.mutate(rollbackPreview)}
            >
              {applyRollback.isPending
                ? "Rolling back…"
                : `Confirm rollback to v${rollbackPreview.targetVersion}`}
            </button>
            <button
              type="button"
              disabled={applyRollback.isPending}
              onClick={() => {
                setRollbackPreview(null);
                applyRollback.reset();
              }}
            >
              Cancel
            </button>
          </div>
        </section>
      )}
      <QueryState
        isPending={historyQuery.isPending}
        isFetching={historyQuery.isFetching}
        error={historyQuery.error}
        data={historyQuery.data}
        refetch={historyQuery.refetch}
        loadingLabel="Loading revision history…"
      >
        {(list) =>
          list.revisions.length === 0 ? (
            <p className="hint">No saved revisions for this scope yet.</p>
          ) : (
            <div className="policy-groups">
              {list.revisions.map((rev) => (
                <article className="release" key={rev.id}>
                  <strong>
                    v{rev.version} ·{" "}
                    {rev.action === "rollback"
                      ? `Rolled back from v${rev.restoredFrom}`
                      : "Saved"}{" "}
                    · {rev.actor}
                  </strong>
                  <span>{formatRevisionTime(rev.createdAt)}</span>
                  {rev.diff.length === 0 ? (
                    <span className="hint">
                      No field override changes recorded.
                    </span>
                  ) : (
                    rev.diff.map((d) => (
                      <p key={d.field}>
                        {fieldLabel(d.field)} ·{" "}
                        {formatDiffValue(d.field, d.before, d.beforeInherited)}{" "}
                        → {formatDiffValue(d.field, d.after, d.afterInherited)}
                      </p>
                    ))
                  )}
                  <div className="actions">
                    <button
                      type="button"
                      disabled={
                        previewRollback.isPending || applyRollback.isPending
                      }
                      onClick={() => {
                        applyRollback.reset();
                        previewRollback.mutate(rev.version);
                      }}
                    >
                      Preview rollback to v{rev.version}
                    </button>
                  </div>
                </article>
              ))}
            </div>
          )
        }
      </QueryState>
    </section>
  );
}
export function Traffic({ session, environments }: Props) {
  const route = useLauncherRoute();
  const allowed = environments.filter(
    (e) => session.global || session.roles[e.key] === "admin",
  );
  const manage = allowed.length > 0 || session.global;
  const tabs = manage
    ? ["rules", "waf", "pages", "analytics", "live", "bans"]
    : ["analytics", "live"];
  const tab = tabs.includes(route.sub) ? route.sub : manage ? "rules" : "live";
  const show = (next: string) =>
    navigateRoute({ section: "SecOps", sub: next });
  const rules = tab === "rules";
  const wafTab = tab === "waf";
  const policyTab = rules || wafTab;
  const missingEnvironment =
    !!route.scopeEnv && !allowed.some((e) => e.key === route.scopeEnv);
  const scopeEnvironment =
    route.scopeEnv || (session.global ? "" : (allowed[0]?.key ?? ""));
  const scope: Scope = {
    environment: scopeEnvironment,
    app: scopeEnvironment ? route.scopeApp : "",
  };
  const select = (next: Scope) =>
    navigateRoute({
      section: "SecOps",
      scopeEnv: next.environment,
      scopeApp: next.environment ? next.app : "",
    });
  const traffic = useQuery({
    queryKey: ["traffic", session.username, scope.environment],
    queryFn: () =>
      inspect(session, { environment: scope.environment, app: "" }),
    enabled: !missingEnvironment && (policyTab || tab === "pages"),
    refetchOnWindowFocus: false,
  });
  const target = useQuery({
    queryKey: ["traffic", session.username, scope.environment, scope.app],
    queryFn: () => inspect(session, scope),
    enabled:
      policyTab &&
      !!scope.app &&
      !missingEnvironment &&
      !!traffic.data?.routes.some((r) => r.app === scope.app),
    refetchOnWindowFocus: false,
  });

  const data = traffic.data;
  const missingApp =
    !!scope.app && !!data && !data.routes.some((r) => r.app === scope.app);
  const activeQuery =
    policyTab && scope.app && !traffic.error && data ? target : traffic;
  const sectionNavItems: SectionNavItem[] = [
    ...(manage
      ? [
          {
            key: "rules",
            label: "Security rules",
            href: routeURL({ ...route, section: "SecOps", sub: "rules" }),
            current: rules,
            onSelect: () => show("rules"),
          },
          {
            key: "waf",
            label: "WAF",
            href: routeURL({ ...route, section: "SecOps", sub: "waf" }),
            current: wafTab,
            onSelect: () => show("waf"),
          },
          {
            key: "pages",
            label: "Error pages",
            href: routeURL({ ...route, section: "SecOps", sub: "pages" }),
            current: tab === "pages",
            onSelect: () => show("pages"),
          },
        ]
      : []),
    {
      key: "analytics",
      label: "Analytics",
      href: routeURL({ ...route, section: "SecOps", sub: "analytics" }),
      current: tab === "analytics",
      onSelect: () => show("analytics"),
    },
    {
      key: "live",
      label: "Live traffic",
      href: routeURL({ ...route, section: "SecOps", sub: "live" }),
      current: tab === "live",
      onSelect: () => show("live"),
    },
    ...(manage
      ? [
          {
            key: "bans",
            label: "Blocklist",
            href: routeURL({ ...route, section: "SecOps", sub: "bans" }),
            current: tab === "bans",
            onSelect: () => show("bans"),
          },
        ]
      : []),
  ];
  return (
    <>
      <h1>SecOps</h1>
      <p>
        Protect public applications and inspect incoming traffic. These rules do
        not affect console access.
      </p>
      <SectionNav label="SecOps sections" items={sectionNavItems} />
      {tab === "analytics" ? (
        <Analytics session={session} environments={environments} />
      ) : tab === "bans" ? (
        <Blocklist session={session} />
      ) : tab === "live" ? (
        <LiveTraffic session={session} environments={environments} />
      ) : missingEnvironment || missingApp ? (
        <section className="site">
          <p role="alert">
            This policy scope no longer exists or is outside your access.
          </p>
          <button
            onClick={() =>
              select({
                environment: missingEnvironment ? "" : scope.environment,
                app: "",
              })
            }
          >
            {missingEnvironment
              ? "Return to available policies"
              : "View environment policy"}
          </button>
        </section>
      ) : (
        <>
          <div className="policy-fields">
            <label>
              Policy scope
              <select
                value={scope.environment}
                onChange={(e) => {
                  select({ environment: e.target.value, app: "" });
                }}
              >
                {session.global && <option value="">Global</option>}
                {allowed.map((e) => (
                  <option key={e.key} value={e.key}>
                    {e.name}
                  </option>
                ))}
              </select>
            </label>
            {scope.environment && (
              <label>
                Application scope
                <select
                  value={scope.app}
                  onChange={(e) => {
                    select({ ...scope, app: e.target.value });
                  }}
                >
                  <option value="">All applications</option>
                  {!data && scope.app && (
                    <option value={scope.app}>{scope.app}</option>
                  )}
                  {data?.routes
                    .filter((r) => r.app)
                    .map((r) => (
                      <option key={r.app} value={r.app}>
                        {allowed
                          .find((e) => e.key === scope.environment)
                          ?.apps?.find((a) => a.key === r.app)?.displayName ||
                          r.app}
                      </option>
                    ))}
                </select>
              </label>
            )}
          </div>
          <QueryState
            isPending={activeQuery.isPending}
            isFetching={activeQuery.isFetching}
            error={activeQuery.error}
            data={activeQuery.data}
            refetch={activeQuery.refetch}
            loadingLabel={
              tab === "pages"
                ? "Loading error page scopes…"
                : wafTab
                  ? "Loading WAF rules…"
                  : "Loading security rules…"
            }
          >
            {(current) =>
              tab === "pages" ? (
                <ErrorPages
                  key={scope.environment + "/" + scope.app}
                  session={session}
                  scope={scope}
                />
              ) : wafTab ? (
                <WafEditor
                  key={"waf-" + scope.environment + "/" + scope.app}
                  session={session}
                  scope={scope}
                  current={current}
                  update={(view) =>
                    queries.setQueryData(
                      [
                        "traffic",
                        session.username,
                        scope.environment,
                        ...(scope.app ? [scope.app] : []),
                      ],
                      view,
                    )
                  }
                />
              ) : (
                <Editor
                  key={scope.environment + "/" + scope.app}
                  session={session}
                  scope={scope}
                  current={current}
                  update={(view) =>
                    queries.setQueryData(
                      [
                        "traffic",
                        session.username,
                        scope.environment,
                        ...(scope.app ? [scope.app] : []),
                      ],
                      view,
                    )
                  }
                />
              )
            }
          </QueryState>
        </>
      )}
    </>
  );
}

function StageOrder({
  initial,
  onChange,
}: {
  initial: string[];
  onChange: () => void;
}) {
  const [order, change] = useState(initial);
  function move(index: number, delta: number) {
    const next = [...order];
    next.splice(index + delta, 0, ...next.splice(index, 1));
    change(next);
    onChange();
  }
  return (
    <>
      <input name="stages" type="hidden" value={order.join("\n")} />
      <ol className="stages">
        {order.map((name, i) => (
          <li key={name}>
            <span>
              {i + 1}. {name}
            </span>
            <button
              type="button"
              disabled={i === 0}
              aria-label={"Move " + name + " up"}
              onClick={() => move(i, -1)}
            >
              ↑
            </button>
            <button
              type="button"
              disabled={i === order.length - 1}
              aria-label={"Move " + name + " down"}
              onClick={() => move(i, 1)}
            >
              ↓
            </button>
          </li>
        ))}
      </ol>
    </>
  );
}
