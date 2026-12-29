import {
  BotChoices,
  Countries,
  MethodChoices,
  MethodOptions,
  PolicyRows,
  RuleOverridesEditor,
  WAFExceptionsEditor,
  botList,
  WAFCategoryChoices,
  SecLangEditor,
  countryList,
  formatRuleOverrides,
  formatWAFExceptions,
  type WAFException,
} from "./PolicyInputs";
import { NetworkList } from "./NetworkList";
import { Analytics } from "./Analytics";
import { ErrorPages } from "./ErrorPages";
import { Blocklist } from "./Blocklist";
import { LiveTraffic, type SampleHandoff } from "./LiveTraffic";
import { WafEditor, type TrafficView } from "./WafEditor";
import { useDraft } from "./drafts";
import { useState, useRef, useLayoutEffect } from "react";
import {
  useQuery,
  useMutation,
  type UseQueryResult,
} from "@tanstack/react-query";
import { queries, api, ApiError, type Session, type Environment } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import {
  Feedback,
  JumpTo,
  QueryState,
  SectionNav,
  StatusRegion,
  type SectionNavItem,
  AbsoluteTime,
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
    "Bypass temporary bans and all seven editable stages on every application. Enter only trusted IPs or CIDRs, one per line. Application authentication and maintenance still apply.",
  ],
  botMode: [
    "Bot mitigation mode",
    "Detect logs suspicious clients without blocking. Throttle applies the bot per-minute quota (429). Challenge serves a local browser check with a signed cookie and falls back to throttle for non-HTML API requests. Block rejects matches (403).",
  ],
  botThreshold: [
    "Bot score threshold",
    "Combined L7 heuristic score from 1 to 100. Higher values require stronger automation signals.",
  ],
  verifiedBots: [
    "Verified bot allowlist",
    "Allowlisted crawler classes matched against locally cached CIDR feeds skip bot penalties.",
  ],
  botExclude: [
    "Bot exclusions",
    "Exact or prefix application paths exempt from bot scoring, one per line. Other access checks still apply.",
  ],
  botThrottlePerMinute: [
    "Bot throttle limit",
    "Requests per minute per client address when flagged in throttle mode or non-HTML challenge fallback.",
  ],
  botBanAfter: [
    "Bot automatic ban threshold",
    "Zero disables bans. Set a count of bot blocks from one address in one minute to issue an app-scoped temporary ban.",
  ],
  botReverseDns: [
    "Verify crawlers with reverse DNS",
    "Optional cached forward-confirmed reverse DNS fallback when a crawler IP is not in the local CIDR cache. Disabled by default.",
  ],
  banExempt: [
    "Automatic ban exemptions",
    "Skip automatic bans and strike tracking for these IPs or CIDRs at this scope. WAF, rate limits, and all other stages still apply.",
  ],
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
  ruleOverrides: [
    "Per-rule WAF overrides",
    "Overrides apply to curated and custom rules. OWASP CRS uses the managed profile mode and its own scoring.",
  ],
  bodyInspectBytes: [
    "WAF body inspection limit",
    "Maximum raw or decompressed body bytes inspected by the WAF (1,024 to 1,048,576 bytes). Default is 131,072 bytes (128 KiB).",
  ],
  bodyOverflow: [
    "WAF body overflow action",
    "Action when a raw or decompressed body exceeds the inspection limit. Detect logs an event without blocking; Block rejects when WAF is in block mode.",
  ],
  wafParanoia: [
    "WAF paranoia level",
    "Higher levels run more rules and may flag additional legitimate requests. Start at level 1.",
  ],
  wafCategories: [
    "Curated WAF rule categories",
    "Applies only to the Launcher curated profile. Manage official OWASP rules from WAF.",
  ],
  wafDisabledRules: [
    "Disabled signature IDs",
    "One ID per line. Use crs- followed by the six-digit rule ID for OWASP CRS.",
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
  wafExceptions: [
    "Scoped WAF exceptions",
    "For CRS, specify the exact crs- rule IDs. Narrow the exception by method, path, parameter, header or source network.",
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
    "Zero disables the limit. Applies to both fixed-length and chunked request bodies.",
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
      "banExempt",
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
    title: "Bot mitigation",
    keys: [
      "botMode",
      "botThreshold",
      "verifiedBots",
      "botExclude",
      "botThrottlePerMinute",
      "botBanAfter",
      "botReverseDns",
    ],
  },
  {
    title: "Web application firewall (WAF)",
    keys: [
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
      "ruleOverrides",
      "rules",
      "secLangRules",
      "wafExceptions",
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
  challengeTTL: [1, 1440],
  challengeDifficulty: [1, 24],
  banAfter: [0, 10000],
  banMinutes: [1, 1440],
  threshold: [1, 100],
  botThreshold: [1, 100],
  botThrottlePerMinute: [1, 1000000],
  botBanAfter: [0, 10000],
  bodyInspectBytes: [1024, 1048576],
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
    return countryList(value as string[]);
  if (key === "verifiedBots" && Array.isArray(value))
    return botList(value as string[]);
  if (
    key === "ruleOverrides" &&
    value &&
    typeof value === "object" &&
    !Array.isArray(value)
  )
    return formatRuleOverrides(value as Record<string, string>);
  if (key === "wafExceptions" && Array.isArray(value))
    return formatWAFExceptions(value as WAFException[]);
  return display(value);
}
type Value =
  | string
  | string[]
  | number
  | boolean
  | Record<string, string>
  | WAFException[];
type View = TrafficView;
type SimulationMatch = {
  id: string;
  score: number;
};
type SampleResult = {
  decision: string;
  stage?: string;
  source?: string;
  reason?: string;
  score?: number;
  threshold?: number;
  matches?: SimulationMatch[];
  countryMatch?: string;
  matchedLimit?: string;
};
type StageTrace = {
  stage: string;
  kind: "fixed" | "stage";
  outcome: "passed" | "blocked" | "detected" | "bypassed" | "skipped";
  source?: string;
  reason?: string;
  detail?: string;
  limit?: number;
  remaining?: number;
  resetSeconds?: number;
  score?: number;
  threshold?: number;
  matches?: SimulationMatch[];
};
type SimulationReport = {
  result: SampleResult;
  stages: StageTrace[];
};
function parseKeyValueLines(
  raw: string,
  separator: ":" | "=",
): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(separator);
    if (idx <= 0) continue;
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}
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
  if (field === "wafProfile") return "WAF rule set";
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
type Props = { session: Session; environments: Environment[] };
function inspect(session: Session, scope: Scope) {
  return api<View>("traffic", { action: "inspect", ...scope }, session.csrf);
}
function isMissingError(error: unknown) {
  return error instanceof ApiError && error.code === "missing";
}
function display(v: Value) {
  return Array.isArray(v)
    ? v.join(", ") || "No entries"
    : typeof v === "boolean"
      ? v
        ? "Enabled"
        : "Disabled"
      : typeof v === "object" && v !== null
        ? formatRuleOverrides(v)
        : v == null
          ? "Not set"
          : v.toLocaleString();
}

function Editor({
  session,
  scope,
  current,
  historyQuery,
  update,
}: {
  session: Session;
  scope: Scope;
  current: View;
  historyQuery: UseQueryResult<PolicyRevisionList>;
  update: (view: View) => void;
}) {
  const cache = useDraft<{
    settings: View["settings"];
    revision: string;
    sample: Record<string, string>;
  }>("policy", scope.environment, scope.app);
  const sampleHandoff = useDraft<SampleHandoff>(
    "test-request",
    scope.environment,
    scope.app,
  );
  const [incoming] = useState(() => sampleHandoff.read());
  useLayoutEffect(() => {
    if (!incoming) return;
    sampleHandoff.clear();
    const target = document.getElementById("sample");
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "start" });
  }, [incoming]);
  const [category, setCategory] = useState(groups[0].title);
  const [search, setSearch] = useState("");
  const query = search.trim().toLowerCase();
  const matchesSetting = (key: Key) =>
    !scope.environment ||
    !["trusted", "requireProxy", "alwaysAllow"].includes(key);
  const matchSearch = (group: string, key: Key) =>
    [group, key, ...fields[key]].some((text) =>
      text.toLowerCase().includes(query),
    );
  const visibleGroups = groups.filter((group) =>
    query
      ? group.keys.some(
          (key) => matchesSetting(key) && matchSearch(group.title, key),
        )
      : !category || category === group.title,
  );
  // Preserve settings owned by other editors and newer launcher versions.
  const editableKeys = groups
    .flatMap((group) => group.keys)
    .filter(matchesSetting);
  function untouchedSettings(): View["settings"] {
    return Object.fromEntries(
      Object.entries(current.settings).filter(
        ([key]) => !editableKeys.includes(key as Key),
      ),
    );
  }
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
  // Keep sensitive simulation inputs in component memory only; never write them to browser storage.
  const [simQuery, setSimQuery] = useState("");
  const [simContentType, setSimContentType] = useState("");
  const [simHeaders, setSimHeaders] = useState("");
  const [simCookies, setSimCookies] = useState("");
  const [simBody, setSimBody] = useState("");
  const [simTraceAll, setSimTraceAll] = useState(false);
  const [baseRevision, setBaseRevision] = useState(
    restored?.revision ?? current.revision,
  );
  const [resetId, reset] = useState(0);
  const stale = baseRevision !== current.revision;
  const allowedCountries = draft?.view.effective.allowCountries as
    string[] | undefined;
  const deniedCountries = draft?.view.effective.denyCountries as
    string[] | undefined;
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
    const settings = untouchedSettings();
    for (const key of editableKeys) {
      if (!enabled[key]) continue;
      const raw = String(form.get(key) ?? "");
      const initial = current.effective[key];
      if (key === "ruleOverrides") {
        try {
          settings[key] = JSON.parse(raw || "{}") as Record<string, string>;
        } catch {
          settings[key] = initial;
        }
      } else if (key === "wafExceptions") {
        try {
          settings[key] = JSON.parse(raw || "[]") as WAFException[];
        } catch {
          settings[key] = initial;
        }
      } else {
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
    }
    const sample = Object.fromEntries(
      ["method", "path", "userAgent", "address", "forwarded"].map((k) => [
        k,
        String(form.get(k) ?? ""),
      ]),
    );
    cache.write({ revision: baseRevision, settings, sample });
    const allow = (
      enabled.allowCountries
        ? settings.allowCountries
        : current.inherited.allowCountries
    ) as string[] | undefined;
    const deny = (
      enabled.denyCountries
        ? settings.denyCountries
        : current.inherited.denyCountries
    ) as string[] | undefined;
    const overlap =
      Array.isArray(allow) && Array.isArray(deny)
        ? allow.filter((code) => deny.includes(code))
        : [];
    if (overlap.join() !== liveConflict.join()) warn(overlap);
  });
  const [, tick] = useState(0);
  function changed() {
    simulate.reset();
    markDirty(true);
    confirmBlock(false);
    setConfirmApply(false);
    tick((n) => n + 1);
    mark(false);
    stage(undefined);
  }
  function collectSettings(form: FormData): View["settings"] {
    const settings = untouchedSettings();
    for (const key of editableKeys) {
      if (!enabled[key]) continue;
      const raw = String(form.get(key) ?? "").trim();
      const initial = current.effective[key];
      if (key === "ruleOverrides") {
        settings[key] = JSON.parse(raw || "{}") as Record<string, string>;
      } else if (key === "wafExceptions") {
        settings[key] = JSON.parse(raw || "[]") as WAFException[];
      } else {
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
    }
    return settings;
  }
  const simulate = useMutation({
    mutationFn: async () => {
      if (!formRef.current) return null;
      const form = new FormData(formRef.current);
      const settings = collectSettings(form);
      const headers = parseKeyValueLines(simHeaders, ":");
      const cookies = parseKeyValueLines(simCookies, "=");
      const sample: Record<string, unknown> = {
        address: String(form.get("address") ?? "").trim(),
        method: String(form.get("method") ?? "").trim(),
        path: String(form.get("path") ?? "").trim(),
      };
      const userAgent = String(form.get("userAgent") ?? "").trim();
      if (userAgent) sample.userAgent = userAgent;
      const forwarded = String(form.get("forwarded") ?? "").trim();
      if (forwarded) sample.forwarded = forwarded;
      const query = simQuery.trim();
      if (query) sample.query = query;
      const contentType = simContentType.trim();
      if (contentType) sample.contentType = contentType;
      if (headers) sample.headers = headers;
      if (cookies) sample.cookies = cookies;
      if (simBody) sample.body = simBody;
      return api<SimulationReport>(
        "traffic/simulate",
        {
          ...scope,
          settings,
          sample,
          traceAll: simTraceAll,
        },
        session.csrf,
      );
    },
  });
  function applyView(nextView: View) {
    cache.clear();
    restore(undefined);
    markDirty(false);
    warn([]);
    confirmBlock(false);
    setConfirmApply(false);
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
    simulate.reset();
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
  const reloadBots = useMutation({
    mutationFn: () => api("traffic/bots", {}, session.csrf),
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
        setConfirmApply(false);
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
      const settings = collectSettings(form);
      const sampleForm = Object.fromEntries(
        ["method", "path", "userAgent", "address", "forwarded"].map((key) => [
          key,
          String(form.get(key) ?? "").trim(),
        ]),
      );
      const parsedHeaders = parseKeyValueLines(simHeaders, ":");
      const parsedCookies = parseKeyValueLines(simCookies, "=");
      const samplePayload = {
        address: sampleForm.address,
        forwarded: sampleForm.forwarded,
        method: sampleForm.method,
        path: sampleForm.path,
        ...(sampleForm.userAgent ? { userAgent: sampleForm.userAgent } : {}),
        ...(simQuery.trim() ? { query: simQuery.trim() } : {}),
        ...(simContentType.trim()
          ? { contentType: simContentType.trim() }
          : {}),
        ...(parsedHeaders ? { headers: parsedHeaders } : {}),
        ...(parsedCookies ? { cookies: parsedCookies } : {}),
        ...(simBody ? { body: simBody } : {}),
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
  const [confirmApply, setConfirmApply] = useState(false);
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
  const disablesBot = Boolean(
    draft &&
    draft.view.effective.botMode === "off" &&
    (current.effective.botMode !== "off" ||
      (draft.settings.botMode === "off" && current.settings.botMode !== "off")),
  );
  const needsApplyConfirm = Boolean(
    draft && (isGlobalScope || disablesWaf || disablesBot),
  );
  return (
    <>
      <form
        className="site"
        ref={formRef}
        onInvalidCapture={(e) => {
          if (e.target instanceof HTMLElement && e.target.closest("[hidden]")) {
            setCategory("");
            setSearch("");
            const field = e.target as HTMLElement;
            requestAnimationFrame(() => field.focus());
          }
        }}
        onChange={(e) => {
          if (
            e.target.id === "ack-country-block" ||
            e.target.id === "find-setting" ||
            e.target.closest("[data-policy-filter]")
          )
            return;
          if (e.target.closest("[data-simulate-only]")) {
            simulate.reset();
            stage(undefined);
            setConfirmApply(false);
            confirmBlock(false);
            return;
          }
          changed();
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
        <div className="policy-summary">
          <strong>Active · {scopeLabel}</strong>
          <span>WAF · {String(current.effective.waf)}</span>
          {current.crsVersion && (
            <span>
              {current.effective.wafProfile === "crs"
                ? "OWASP CRS " + current.crsVersion
                : "Launcher curated"}
            </span>
          )}
          <span>Bots · {String(current.effective.botMode)}</span>
          <span>{Object.keys(current.settings).length} local settings</span>
        </div>
        <p>
          Check a setting to override it here. Uncheck to inherit. Preview all
          changes before applying. Console access is unaffected.
        </p>
        <JumpTo
          sections={{ sample: "Try a request", history: "Revision history" }}
        />
        <details className="policy-feeds">
          <summary>Country data, verified bots and WAF signatures</summary>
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
          <div className="release">
            <strong>Verified-bot feeds</strong>
            <span>
              {current.botFeed?.networks
                ? current.botFeed.networks.toLocaleString() +
                  (current.botFeed.networks === 1
                    ? " network loaded."
                    : " networks loaded.") +
                  (current.botFeed.updatedAt
                    ? " Updated " +
                      new Date(
                        current.botFeed.updatedAt * 1000,
                      ).toLocaleString() +
                      "."
                    : "")
                : "No networks loaded. Verified crawlers match once CIDR feeds are cached."}
            </span>
            {current.botFeed?.failed && (
              <p role="alert">
                {current.botFeed.error ||
                  "Could not update verified-bot feeds."}{" "}
                {current.botFeed.networks
                  ? "The previous cached CIDR list remains active."
                  : "Bot feed matching will resume after the next successful download."}
              </p>
            )}
            <small>
              Published search and monitoring crawler CIDR ranges download into
              a local cache and refresh daily; no client data leaves the
              launcher.
            </small>
            {session.global && (
              <div>
                <button
                  type="button"
                  disabled={reloadBots.isPending || edit.isPending}
                  onClick={() => reloadBots.mutate()}
                >
                  {reloadBots.isPending
                    ? "Refreshing verified-bot feeds…"
                    : "Refresh verified-bot feeds"}
                </button>
              </div>
            )}
            <Feedback error={reloadBots.error} />
          </div>
          {current.wafBundle && (
            <div className="release">
              <strong>Launcher curated signatures</strong>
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
                  {current.wafBundle.error ||
                    "Could not update WAF rule bundle."}{" "}
                  The previous valid bundle remains active.
                </p>
              )}
              <small>
                {current.wafBundle.remoteUrl
                  ? `Curated bundles are verified with Ed25519 and refreshed daily from ${current.wafBundle.remoteUrl}. All request inspection runs locally; no client IP or request payload leaves the launcher.`
                  : "The curated profile uses the embedded launcher bundle. Official OWASP CRS updates ship with launcher releases."}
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
        </details>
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
        <div className="rule-controls">
          <label>
            Find a setting
            <input
              type="search"
              id="find-setting"
              placeholder="Name or description"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") e.preventDefault();
              }}
            />
          </label>
          <div className="actions" role="group" aria-label="Rule categories">
            {[...groups.map((g) => g.title), ""].map((title) => (
              <button
                key={title}
                type="button"
                aria-pressed={!query && category === title}
                onClick={() => {
                  setCategory(title);
                  setSearch("");
                }}
              >
                {title || "All settings"}
              </button>
            ))}
          </div>
        </div>
        {!visibleGroups.length && (
          <p role="status">
            No matching settings. Select a category or clear the search.
          </p>
        )}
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
              hidden={!visibleGroups.includes(group)}
              disabled={edit.isPending || stale}
              className="policy-fields"
            >
              <legend>{group.title}</legend>
              {group.keys.filter(matchesSetting).map((key) => {
                const [title, hint] = fields[key];
                const inactive =
                  key === "wafCategories" &&
                  current.effective.wafProfile === "crs";
                const value = restored?.settings[key] ?? current.effective[key];
                return (
                  <div
                    className="release"
                    key={key}
                    hidden={!!query && !matchSearch(group.title, key)}
                  >
                    {inactive && (
                      <strong>
                        Inactive · Switch to Launcher curated in WAF to edit
                        these categories.
                      </strong>
                    )}
                    <div inert={inactive}>
                      <label className="toggle">
                        <input
                          type="checkbox"
                          disabled={inactive}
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
                            <StageOrder
                              initial={value as string[]}
                              onChange={changed}
                            />
                          ) : (key === "allowCountries" ||
                              key === "denyCountries") &&
                            Array.isArray(value) &&
                            current.countryOptions ? (
                            <Countries
                              title={title}
                              name={key}
                              initial={value as string[]}
                              options={current.countryOptions}
                              changed={changed}
                            />
                          ) : key === "verifiedBots" &&
                            Array.isArray(value) &&
                            current.botOptions ? (
                            <BotChoices
                              title={title}
                              name={key}
                              initial={value as string[]}
                              options={current.botOptions}
                              changed={changed}
                            />
                          ) : key === "methods" && Array.isArray(value) ? (
                            <MethodChoices
                              title={title}
                              name={key}
                              initial={value as string[]}
                              changed={changed}
                            />
                          ) : key === "ruleOverrides" &&
                            value &&
                            typeof value === "object" &&
                            !Array.isArray(value) ? (
                            <RuleOverridesEditor
                              curatedWAFRules={
                                current.effective.wafProfile === "crs"
                                  ? []
                                  : (current.curatedRules ?? [])
                              }
                              name={key}
                              initial={value as Record<string, string>}
                              customRules={
                                Array.isArray(current.effective.rules)
                                  ? (current.effective.rules as string[])
                                  : []
                              }
                              changed={changed}
                            />
                          ) : key === "wafExceptions" &&
                            Array.isArray(value) ? (
                            <WAFExceptionsEditor
                              name={key}
                              initial={value as WAFException[]}
                              changed={changed}
                            />
                          ) : key === "wafCategories" &&
                            Array.isArray(value) ? (
                            <WAFCategoryChoices
                              name={key}
                              initial={value as string[]}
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
                              initial={value as string[]}
                              changed={changed}
                            />
                          ) : (key === "paths" ||
                              key === "allowedPaths" ||
                              key === "pathLimits" ||
                              key === "rules") &&
                            Array.isArray(value) ? (
                            <PolicyRows
                              name={key}
                              initial={value as string[]}
                              changed={changed}
                            />
                          ) : Array.isArray(value) &&
                            [
                              "trusted",
                              "allow",
                              "deny",
                              "alwaysAllow",
                              "banExempt",
                              "maintenanceBypass",
                            ].includes(key) ? (
                            <NetworkList
                              name={key}
                              aria-label={title + " override"}
                              rows={3}
                              defaultValue={(value as string[]).join("\n")}
                            />
                          ) : Array.isArray(value) ? (
                            <textarea
                              name={key}
                              aria-label={title + " override"}
                              rows={2}
                              defaultValue={(value as string[]).join("\n")}
                            />
                          ) : key === "challengeFallback" ? (
                            <select
                              name={key}
                              aria-label={title + " override"}
                              defaultValue={String(value)}
                            >
                              <option value="detect">Detect (log only)</option>
                              <option value="block">
                                Block (HTTP 403, no ban)
                              </option>
                            </select>
                          ) : key === "bodyOverflow" ? (
                            <select
                              name={key}
                              aria-label={title + " override"}
                              defaultValue={String(value)}
                            >
                              <option value="detect">Detect</option>
                              <option value="block">Block</option>
                              <option value="allow">Allow</option>
                            </select>
                          ) : typeof current.effective[key] === "string" ? (
                            <select
                              name={key}
                              aria-label={title + " override"}
                              defaultValue={String(value)}
                            >
                              {key === "botMode" ? (
                                <>
                                  <option value="detect">Detect</option>
                                  <option value="throttle">Throttle</option>
                                  <option value="challenge">Challenge</option>
                                  <option value="block">Block</option>
                                  <option value="off">Off</option>
                                </>
                              ) : (
                                <>
                                  <option value="detect">Detect</option>
                                  <option value="challenge">Challenge</option>
                                  <option value="block">Block</option>
                                  <option value="off">Off</option>
                                </>
                              )}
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
                  </div>
                );
              })}
            </fieldset>
          ))}
        </div>
        <h2 id="sample" tabIndex={-1}>
          Try a request
        </h2>
        {incoming && (
          <div className="release">
            <strong>Sample from Live traffic · {scopeLabel}</strong>Only the
            method and path were copied. Use synthetic values for any other
            inputs. This sample may produce a different decision.
          </div>
        )}
        <p>
          Test the draft locally. Simulation uses the supplied headers and local
          bot feeds. It skips reverse DNS, sends no traffic to the application
          and consumes no quota. Preview rules to review the policy change
          before applying it.
        </p>
        <fieldset
          data-simulate-only="true"
          key={"sample-" + resetId}
          className="policy-fields"
          disabled={edit.isPending || stale}
        >
          <legend className="sr-only">Sample request</legend>
          <label>
            Peer IP
            <input
              name="address"
              defaultValue={
                (incoming ? undefined : restored?.sample.address) ??
                "192.0.2.10"
              }
              required
            />
          </label>
          <label>
            Forwarded addresses
            <input
              name="forwarded"
              defaultValue={incoming ? undefined : restored?.sample.forwarded}
              placeholder="Optional"
            />
          </label>
          <label>
            Request method
            <input
              name="method"
              list="request-methods"
              defaultValue={
                incoming?.method ?? restored?.sample.method ?? "GET"
              }
              pattern="[A-Z]{1,20}"
              required
            />
          </label>
          <label>
            Application path
            <input
              name="path"
              defaultValue={incoming?.path ?? restored?.sample.path ?? "/"}
              pattern="/.*"
              required
            />
          </label>
        </fieldset>
        <fieldset
          data-simulate-only="true"
          className="policy-fields"
          disabled={simulate.isPending || edit.isPending || stale}
        >
          <label>
            User-Agent
            <input
              name="userAgent"
              defaultValue={
                (incoming ? undefined : restored?.sample.userAgent) ?? ""
              }
              placeholder="Optional (e.g. curl/8.5.0)"
            />
          </label>
          <label>
            Query string
            <input
              value={simQuery}
              onChange={(e) => setSimQuery(e.target.value)}
              placeholder="Optional, e.g. q=search&page=1"
            />
          </label>
          <label>
            Content-Type
            <input
              value={simContentType}
              onChange={(e) => setSimContentType(e.target.value)}
              placeholder="Optional, e.g. application/json"
            />
          </label>
          <label>
            Request headers
            <textarea
              rows={2}
              value={simHeaders}
              onChange={(e) => setSimHeaders(e.target.value)}
              placeholder="Optional, one Name: value per line"
            />
          </label>
          <label>
            Cookies
            <textarea
              rows={2}
              value={simCookies}
              onChange={(e) => setSimCookies(e.target.value)}
              placeholder="Optional, one name=value per line"
            />
          </label>
          <label className="sim-body-field">
            Request body
            <textarea
              rows={3}
              value={simBody}
              onChange={(e) => setSimBody(e.target.value)}
              placeholder="Optional, up to 128 KiB"
            />
          </label>
          <label className="toggle sim-body-field">
            <input
              type="checkbox"
              checked={simTraceAll}
              onChange={(e) => setSimTraceAll(e.target.checked)}
            />
            Continue tracing remaining stages after a block
          </label>
        </fieldset>
        <div className="actions">
          <button
            type="button"
            disabled={simulate.isPending || edit.isPending || stale}
            onClick={() => simulate.mutate()}
          >
            {simulate.isPending ? "Simulating…" : "Simulate request"}
          </button>
          <button type="submit" disabled={edit.isPending || stale}>
            Preview rules
          </button>
        </div>
        <Feedback error={simulate.error} />
        <Feedback error={edit.error} />
        {simulate.data && !stale && (
          <section
            className="release sim-report"
            aria-label="Simulation result"
          >
            <strong role="status">
              Simulation decision · {simulate.data.result.decision}
            </strong>
            <div className="sim-meta">
              {simulate.data.result.stage && (
                <span>Stage · {simulate.data.result.stage}</span>
              )}
              {simulate.data.result.source && (
                <span>Source · {simulate.data.result.source}</span>
              )}
              {simulate.data.result.reason &&
                simulate.data.result.reason !==
                  simulate.data.result.decision && (
                  <span>Reason · {simulate.data.result.reason}</span>
                )}
              {simulate.data.result.countryMatch && (
                <span>{simulate.data.result.countryMatch}</span>
              )}
              {simulate.data.result.matchedLimit && (
                <span>Path limit · {simulate.data.result.matchedLimit}</span>
              )}
              {!!simulate.data.result.threshold &&
                !!simulate.data.result.score && (
                  <span>
                    WAF score · {simulate.data.result.score} /{" "}
                    {simulate.data.result.threshold}
                  </span>
                )}
            </div>
            {simulate.data.result.matches &&
              simulate.data.result.matches.length > 0 && (
                <div className="sim-matches">
                  <strong>Matched WAF rules</strong>
                  <ul>
                    {simulate.data.result.matches.map((m) => (
                      <li key={m.id}>
                        <code>{m.id}</code> (+{m.score})
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            <strong>Stage trace</strong>
            <ol className="sim-trace">
              {simulate.data.stages.map((item, idx) => (
                <li key={item.stage + "-" + idx}>
                  <span className="sim-stage-name">{item.stage}</span>
                  <span className={`sim-outcome sim-outcome-${item.outcome}`}>
                    {item.outcome}
                  </span>
                  {item.source && (
                    <span className="sim-source">source: {item.source}</span>
                  )}
                  {item.reason && <span>{item.reason}</span>}
                  {item.detail && (
                    <span className="sim-detail">{item.detail}</span>
                  )}
                  {item.limit ? (
                    <span className="sim-detail">
                      Quota {item.remaining} / {item.limit}
                      {item.resetSeconds
                        ? ` · resets in ${item.resetSeconds}s`
                        : ""}
                    </span>
                  ) : null}
                  {item.matches && item.matches.length > 0 && (
                    <span className="sim-detail">
                      Rules:{" "}
                      {item.matches
                        .map((m) => `${m.id} (+${m.score})`)
                        .join(", ")}
                    </span>
                  )}
                </li>
              ))}
            </ol>
          </section>
        )}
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
            {draft.view.botMatch && <span>{draft.view.botMatch}</span>}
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
      <PolicyHistory
        session={session}
        scope={scope}
        current={current}
        dirty={dirty}
        historyQuery={historyQuery}
        onApplied={applyView}
        onReload={reloadPolicy}
      />
      <ConfirmDialog
        open={Boolean(confirmApply && draft && !stale)}
        title={
          disablesWaf || disablesBot
            ? "Confirm protection downgrade"
            : "Apply Global policy"
        }
        ariaLabel="Confirm policy apply"
        message={`Apply security policy changes to ${isGlobalScope ? "Global (all environments)" : scopeLabel}?`}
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
              {disablesBot && (
                <p role="alert" className="warning">
                  This update turns bot mitigation off for {scopeLabel}.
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
  dirty,
  historyQuery,
  onApplied,
  onReload,
}: {
  session: Session;
  scope: Scope;
  current: View;
  dirty: boolean;
  historyQuery: UseQueryResult<PolicyRevisionList>;
  onApplied: (view: View) => void;
  onReload: () => void;
}) {
  const [comparison, setRollbackPreview] = useState<RollbackView | null>(null);
  const [confirmRollback, setConfirmRollback] = useState(false);
  const rollbackPreview =
    comparison?.view.revision === current.revision ? comparison : null;
  const [rollbackMessage, setRollbackMessage] = useState<{
    revision: string;
    text: string;
  } | null>(null);
  const scopeLabel = scope.app
    ? `${scope.environment}/${scope.app}`
    : scope.environment || "Global";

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
      setConfirmRollback(false);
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
      setConfirmRollback(false);
      setRollbackPreview(null);
      onApplied(result.view);
      setRollbackMessage({
        revision: result.view.revision,
        text: `Policy rolled back to v${result.targetVersion}`,
      });
      await queries.invalidateQueries({ queryKey: ["traffic-revisions"] });
    },
  });

  const rollbackError = applyRollback.error ?? previewRollback.error;
  const isConflict =
    rollbackError instanceof ApiError && rollbackError.code === "revision";
  const rollbackAllowed = rollbackPreview?.view.effective.allowCountries as
    string[] | undefined;
  const rollbackDenied = rollbackPreview?.view.effective.denyCountries as
    string[] | undefined;
  const rollbackConflicts =
    Array.isArray(rollbackAllowed) && Array.isArray(rollbackDenied)
      ? rollbackAllowed.filter((code) => rollbackDenied.includes(code))
      : [];
  const rollbackBlocksAll =
    Array.isArray(rollbackAllowed) &&
    rollbackAllowed.length > 0 &&
    rollbackConflicts.length === rollbackAllowed.length;
  const rollbackRoutes = rollbackPreview
    ? rollbackPreview.view.routes.filter((r) => r.app)
    : [];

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
      <StatusRegion as="p">
        {rollbackMessage?.revision === current.revision
          ? rollbackMessage.text
          : null}
      </StatusRegion>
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
              disabled={applyRollback.isPending || !rollbackPreview.diff.length}
              onClick={() => {
                applyRollback.reset();
                setConfirmRollback(true);
              }}
            >
              {applyRollback.isPending
                ? "Rolling back…"
                : `Rollback to v${rollbackPreview.targetVersion}`}
            </button>
            <button
              type="button"
              disabled={applyRollback.isPending}
              onClick={() => {
                setConfirmRollback(false);
                setRollbackPreview(null);
                applyRollback.reset();
              }}
            >
              Cancel
            </button>
          </div>
        </section>
      )}
      <ConfirmDialog
        open={Boolean(confirmRollback && rollbackPreview)}
        title={
          rollbackPreview
            ? `Rollback policy to v${rollbackPreview.targetVersion}`
            : ""
        }
        ariaLabel="Confirm policy rollback"
        formKey={rollbackPreview?.targetVersion ?? "closed"}
        message={
          rollbackPreview
            ? `Restore policy revision v${rollbackPreview.targetVersion} for ${scopeLabel}?`
            : ""
        }
        impact={
          rollbackPreview && (
            <>
              {dirty && (
                <p role="alert" className="warning">
                  You have unsaved local edits for {scopeLabel}. Rolling back
                  will discard your unsaved draft.
                </p>
              )}
              {rollbackPreview.view.warning && (
                <p role="alert">{rollbackPreview.view.warning}</p>
              )}
              {rollbackConflicts.length > 0 && (
                <p role="alert">
                  Denied countries take priority. Blocked —{" "}
                  {countryList(rollbackConflicts)}.
                </p>
              )}
              <strong>Changed fields</strong>
              {rollbackPreview.diff.length === 0 ? (
                <p className="hint">
                  This revision matches the current active overrides.
                </p>
              ) : (
                rollbackPreview.diff.map((d) => (
                  <p key={d.field}>
                    {fieldLabel(d.field)} ·{" "}
                    {formatDiffValue(d.field, d.before, d.beforeInherited)} →{" "}
                    {formatDiffValue(d.field, d.after, d.afterInherited)}
                  </p>
                ))
              )}
              <strong>Affected routes</strong>
              {rollbackRoutes.length === 0 ? (
                <p>No applications yet</p>
              ) : (
                rollbackRoutes.map((r) => (
                  <p key={r.environment + "/" + r.app}>
                    {r.environment}/{r.app} · {r.alias} {r.domain}
                    {r.port ? " · port " + r.port : ""}
                  </p>
                ))
              )}
            </>
          )
        }
        checkboxLabel={
          rollbackBlocksAll
            ? "I understand that every allowed country will be blocked when country checks run."
            : undefined
        }
        confirmLabel={
          rollbackPreview
            ? `Confirm rollback to v${rollbackPreview.targetVersion}`
            : "Confirm rollback"
        }
        pendingLabel="Rolling back…"
        danger
        isPending={applyRollback.isPending}
        error={confirmRollback ? applyRollback.error : null}
        onConfirm={() => {
          if (!rollbackPreview?.diff.length) return;
          applyRollback.mutate(rollbackPreview);
        }}
        onClose={() => {
          setConfirmRollback(false);
          if (!applyRollback.isPending && !isConflict) applyRollback.reset();
        }}
      />
      <QueryState
        isPending={historyQuery.isPending}
        isFetching={historyQuery.isFetching}
        error={historyQuery.error}
        data={historyQuery.data}
        dataUpdatedAt={historyQuery.dataUpdatedAt}
        refetch={historyQuery.refetch}
        loadingLabel="Loading revision history…"
      >
        {(list) => {
          const revisions = Array.isArray(list?.revisions)
            ? list.revisions
            : [];
          return revisions.length === 0 ? (
            <p className="hint">No saved revisions for this scope yet.</p>
          ) : (
            <div className="policy-groups">
              {revisions.map((rev, index) => (
                <article className="release" key={rev.id}>
                  <strong>
                    v{rev.version} ·{" "}
                    {rev.action === "rollback"
                      ? `Rolled back from v${rev.restoredFrom}`
                      : "Saved"}{" "}
                    · {rev.actor}{" "}
                    {index === 0 &&
                      list.revision === current.revision &&
                      "· Active revision"}
                  </strong>
                  <AbsoluteTime value={rev.createdAt} />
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
          );
        }}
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
  const tab = route.sub;
  const show = (next: string) =>
    navigateRoute({
      section: "SecOps",
      sub: next,
      scopeApp: next === "" ? "" : route.scopeApp,
    });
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
  const scopeKey = `${scope.environment}/${scope.app}`;
  const [missingPagesScope, setMissingPagesScope] = useState("");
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
    enabled: policyTab && !!scope.app && !missingEnvironment,
    refetchOnWindowFocus: false,
  });

  const data = traffic.data;
  const missingAppFromTraffic =
    !!scope.app &&
    ((!!data && !data.routes.some((r) => r.app === scope.app)) ||
      (policyTab && isMissingError(target.error)) ||
      (tab === "pages" && missingPagesScope === scopeKey));
  const revisionParams = new URLSearchParams();
  if (scope.environment) revisionParams.set("environment", scope.environment);
  if (scope.app) revisionParams.set("app", scope.app);
  const revisionsRoute = revisionParams.toString()
    ? "traffic/revisions?" + revisionParams.toString()
    : "traffic/revisions";
  const historyQuery = useQuery({
    queryKey: [
      "traffic-revisions",
      session.username,
      scope.environment,
      scope.app,
    ],
    queryFn: () => api<PolicyRevisionList>(revisionsRoute),
    enabled: rules && !missingEnvironment && !missingAppFromTraffic,
    refetchOnWindowFocus: false,
  });
  const missingApp =
    missingAppFromTraffic ||
    (!!scope.app && rules && isMissingError(historyQuery.error));
  const activeQuery = policyTab && scope.app ? target : traffic;
  const selectedEnvironment = allowed.find((e) => e.key === scope.environment);
  const sectionNavItems: SectionNavItem[] = [
    ["", "Overview"],
    ["live", "Live traffic"],
    ["analytics", "Analytics"],
    ...(manage && !missingEnvironment
      ? [
          ["bans", "Blocklist"],
          ["rules", "Security rules"],
          ["waf", "WAF"],
          ["pages", "Error pages"],
        ]
      : []),
  ].map(([key, label]) => ({
    key: key || "overview",
    label,
    current: tab === key,
    href: routeURL({
      ...route,
      section: "SecOps",
      sub: key,
      scopeApp: key === "" ? "" : route.scopeApp,
    }),
    onSelect: () => show(key),
  }));
  return (
    <>
      <h1>SecOps</h1>
      <SectionNav label="SecOps sections" items={sectionNavItems} />
      {tab === "analytics" || !tab ? (
        <Analytics
          key={tab}
          overview={!tab}
          session={session}
          environments={environments}
        />
      ) : tab === "bans" ? (
        <Blocklist
          key={scopeKey}
          session={session}
          environments={environments}
        />
      ) : tab === "live" ? (
        <LiveTraffic
          key={scopeKey}
          session={session}
          environments={environments}
        />
      ) : missingEnvironment || missingApp ? (
        <section className="site">
          <p role="alert">
            This policy scope no longer exists or is outside your access.
          </p>
          <button
            onClick={() => {
              setMissingPagesScope("");
              select({
                environment: missingEnvironment ? "" : scope.environment,
                app: "",
              });
            }}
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
                    <option value={scope.app}>
                      {selectedEnvironment?.apps?.find(
                        (a) => a.key === scope.app,
                      )?.displayName || scope.app}
                    </option>
                  )}
                  {data?.routes
                    .filter((r) => r.app)
                    .map((r) => (
                      <option key={r.app} value={r.app}>
                        {selectedEnvironment?.apps?.find((a) => a.key === r.app)
                          ?.displayName || r.app}
                      </option>
                    ))}
                </select>
              </label>
            )}
          </div>
          {tab === "pages" ? (
            <ErrorPages
              key={scope.environment + "/" + scope.app}
              session={session}
              scope={scope}
              onMissingScope={() => setMissingPagesScope(scopeKey)}
            />
          ) : (
            <QueryState
              isPending={activeQuery.isPending}
              isFetching={activeQuery.isFetching}
              error={activeQuery.error}
              data={activeQuery.data}
              dataUpdatedAt={activeQuery.dataUpdatedAt}
              refetch={activeQuery.refetch}
              loadingLabel={
                wafTab ? "Loading WAF rules…" : "Loading security rules…"
              }
            >
              {(current) =>
                wafTab ? (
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
                    historyQuery={historyQuery}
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
          )}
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
