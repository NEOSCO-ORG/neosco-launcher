import { useSyncExternalStore } from "react";

const basePath = "/neosco-launcher/";

const sectionPaths = {
  Environments: "environments",
  Users: "users",
  "Shared secrets": "shared-secrets",
  "Audit log": "audit-log",
  "Public status": "public-status",
  Fleet: "fleet",
  Alerts: "alerts",
  SecOps: "secops",
  // The /metrics path is reserved for authenticated Prometheus scrapes.
  Metrics: "monitoring",
  Security: "security",
  Installation: "installation",
} as const satisfies Record<string, string>;

export type SectionName = keyof typeof sectionPaths;
export type SectionScope = "hub" | "mixed" | "launcher";
export type SectionMeta = {
  scope: SectionScope;
  requiresOverview: boolean;
};

export const sectionMeta: Record<SectionName, SectionMeta> = {
  Environments: { scope: "launcher", requiresOverview: true },
  Users: { scope: "launcher", requiresOverview: true },
  "Shared secrets": { scope: "launcher", requiresOverview: true },
  "Audit log": { scope: "launcher", requiresOverview: true },
  "Public status": { scope: "launcher", requiresOverview: true },
  Fleet: { scope: "hub", requiresOverview: false },
  Alerts: { scope: "launcher", requiresOverview: true },
  SecOps: { scope: "launcher", requiresOverview: true },
  Metrics: { scope: "launcher", requiresOverview: true },
  Security: { scope: "mixed", requiresOverview: false },
  Installation: { scope: "launcher", requiresOverview: true },
};

function isSectionName(value: string): value is SectionName {
  return Object.hasOwn(sectionPaths, value);
}

export function getSectionMeta(section: string): SectionMeta {
  return isSectionName(section)
    ? sectionMeta[section]
    : sectionMeta.Environments;
}

export function routeRequiresOverview(route: LauncherRoute): boolean {
  if (route.environment) return true;
  return getSectionMeta(route.section).requiresOverview;
}
const pathSections = Object.fromEntries(
  Object.entries(sectionPaths).map(([section, path]) => [path, section]),
);
const secopsTabs = ["rules", "waf", "pages", "analytics", "live", "bans"];
const secopsTabLabels: Record<string, string> = {
  rules: "Security rules",
  waf: "WAF",
  pages: "Error pages",
  analytics: "Analytics",
  live: "Live traffic",
  bans: "Blocklist",
};
const appTitle = "Neosco Launcher";
const keyPattern = /^[a-z][a-z0-9-]{0,39}$/;

export type LauncherRoute = {
  unavailable?: boolean;
  invalidScope?: boolean;
  invalidLauncher?: boolean;
  section: string;
  environment: string;
  application: string;
  view: string;
  sub: string;
  scopeEnv: string;
  scopeApp: string;
  launcher: string;
};

export type RouteTitleOptions = {
  environmentName?: string;
  launcherName?: string;
  unavailable?: boolean;
  switchingLauncher?: boolean;
  connectionError?: boolean;
};

export function formatDocumentTitle(
  ...parts: Array<string | undefined | false | null>
): string {
  const segments = parts
    .map((part) => (typeof part === "string" ? part.trim() : ""))
    .filter(Boolean);
  return [...segments, appTitle].join(" - ");
}

export function formatRouteAnnouncement(title: string): string {
  const suffix = ` - ${appTitle}`;
  return title.endsWith(suffix) ? title.slice(0, -suffix.length) : title;
}

export function resolveRouteTitle(
  route: LauncherRoute,
  options: RouteTitleOptions = {},
): string {
  const launcherLabel = options.launcherName?.trim() || route.launcher || "";

  if (options.switchingLauncher) {
    return formatDocumentTitle("Switching launcher", launcherLabel);
  }

  if (options.connectionError && routeRequiresOverview(route)) {
    const target =
      options.launcherName?.trim() ||
      (route.launcher ? "Remote launcher" : "Local launcher");
    return formatDocumentTitle(`${target} unavailable`);
  }

  if (options.unavailable || route.unavailable) {
    if (route.invalidScope && route.invalidLauncher) {
      return formatDocumentTitle("Link is invalid");
    }
    if (route.invalidScope) {
      return formatDocumentTitle("Policy link is invalid", launcherLabel);
    }
    if (route.invalidLauncher) {
      return formatDocumentTitle("Launcher link is invalid");
    }
    return formatDocumentTitle("Destination unavailable", launcherLabel);
  }

  if (route.section === "Environments" && route.environment) {
    const envLabel = options.environmentName?.trim() || route.environment;
    if (route.application) {
      return formatDocumentTitle(route.application, envLabel, launcherLabel);
    }
    if (route.view === "databases") {
      return formatDocumentTitle("Databases", envLabel, launcherLabel);
    }
    if (route.view === "sources") {
      return formatDocumentTitle("Release sources", envLabel, launcherLabel);
    }
    return formatDocumentTitle("Applications", envLabel, launcherLabel);
  }

  if (route.section === "SecOps") {
    const subLabel = route.sub ? secopsTabLabels[route.sub] : "";
    return formatDocumentTitle(subLabel, "SecOps", launcherLabel);
  }

  const section = isSectionName(route.section) ? route.section : "Environments";
  return formatDocumentTitle(section, launcherLabel);
}

const emptyRoute: LauncherRoute = {
  section: "Environments",
  environment: "",
  application: "",
  view: "",
  sub: "",
  scopeEnv: "",
  scopeApp: "",
  launcher: "",
};

function clean(route: LauncherRoute): LauncherRoute {
  const section = isSectionName(route.section) ? route.section : "Environments";
  const environment =
    section === "Environments" && keyPattern.test(route.environment)
      ? route.environment
      : "";
  const view =
    environment && (route.view === "databases" || route.view === "sources")
      ? route.view
      : "";
  const application =
    environment && !view && keyPattern.test(route.application)
      ? route.application
      : "";
  const sub =
    section === "SecOps" && secopsTabs.includes(route.sub) ? route.sub : "";
  const scopeEnv =
    (section === "SecOps" || section === "Shared secrets") &&
    keyPattern.test(route.scopeEnv)
      ? route.scopeEnv
      : "";
  const scopeApp =
    scopeEnv && keyPattern.test(route.scopeApp) ? route.scopeApp : "";
  const launcher = keyPattern.test(route.launcher) ? route.launcher : "";
  return {
    unavailable: route.unavailable,
    invalidScope: route.invalidScope === true,
    invalidLauncher: route.invalidLauncher === true,
    section,
    environment,
    application,
    view,
    sub,
    scopeEnv,
    scopeApp,
    launcher,
  };
}

function decode(value: string) {
  try {
    return decodeURIComponent(value);
  } catch {
    return "";
  }
}

function parseLocation(): LauncherRoute {
  if (typeof window === "undefined") return emptyRoute;
  const path = window.location.pathname;
  if (!path.startsWith(basePath)) return emptyRoute;
  const segments = path
    .slice(basePath.length)
    .split("/")
    .filter(Boolean)
    .map(decode);
  const params = new URLSearchParams(window.location.search);
  let section = "Environments";
  let environment = "";
  let application = "";
  let view = "";
  let sub = "";
  if (segments[0] === "secops") {
    section = "SecOps";
    sub = segments[1] ?? "";
  } else if (segments[0] === "environments") {
    section = "Environments";
    environment = segments[1] ?? "";
    if (segments[2] === "apps") application = segments[3] ?? "";
    else view = segments[2] ?? "";
  } else if (segments[0] && Object.hasOwn(pathSections, segments[0])) {
    section = pathSections[segments[0]];
  } else if (segments.length > 0) {
    return clean({
      ...emptyRoute,
      unavailable: true,
      launcher: params.get("launcher") ?? "",
    });
  }
  let scopeEnv = "";
  let scopeApp = "";
  let invalidScope = false;
  if (section === "SecOps" || section === "Shared secrets") {
    const scope = params.get("scope") ?? "";
    if (scope) {
      const slash = scope.indexOf("/");
      if (slash < 0) {
        if (keyPattern.test(scope)) scopeEnv = scope;
        else invalidScope = true;
      } else {
        const env = scope.slice(0, slash);
        const app = scope.slice(slash + 1);
        if (
          keyPattern.test(env) &&
          keyPattern.test(app) &&
          !app.includes("/")
        ) {
          scopeEnv = env;
          scopeApp = app;
        } else {
          invalidScope = true;
        }
      }
    }
  }
  const rawLauncher = params.get("launcher") ?? "";
  const invalidLauncher = !!rawLauncher && !keyPattern.test(rawLauncher);
  const launcher = rawLauncher && !invalidLauncher ? rawLauncher : "";
  const unavailable =
    invalidScope ||
    invalidLauncher ||
    segments.some((s) => !keyPattern.test(s)) ||
    (section === "Environments"
      ? segments.length > 4 ||
        (segments[2] === "apps"
          ? !application
          : segments.length > 3 ||
            (!!view && !["databases", "sources"].includes(view)))
      : section === "SecOps"
        ? segments.length > 2 || (!!sub && !secopsTabs.includes(sub))
        : segments.length > 1);
  return clean({
    unavailable,
    invalidScope,
    invalidLauncher,
    section,
    environment,
    application,
    view,
    sub,
    scopeEnv,
    scopeApp,
    launcher,
  });
}

export function routeURL(route: LauncherRoute) {
  const next = clean(route);
  const params = new URLSearchParams();
  if (next.launcher) params.set("launcher", next.launcher);
  if (next.section === "SecOps" || next.section === "Shared secrets") {
    const scope = next.scopeEnv
      ? next.scopeEnv + (next.scopeApp ? "/" + next.scopeApp : "")
      : "";
    if (scope) params.set("scope", scope);
  }
  let path: string = isSectionName(next.section)
    ? sectionPaths[next.section]
    : sectionPaths.Environments;
  if (next.section === "Environments") {
    if (next.environment) {
      path += "/" + encodeURIComponent(next.environment);
      if (next.application)
        path += "/apps/" + encodeURIComponent(next.application);
      else if (next.view) path += "/" + next.view;
    }
  } else if (next.section === "SecOps" && next.sub) {
    path = "secops/" + next.sub;
  }
  const query = params.toString();
  return basePath + path + (query ? "?" + query : "");
}

let current = parseLocation();
if (typeof window !== "undefined") {
  const canonical = routeURL(current);
  if (
    !current.unavailable &&
    canonical !== window.location.pathname + window.location.search
  ) {
    window.history.replaceState(null, "", canonical);
  }
}

const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

if (typeof window !== "undefined") {
  window.addEventListener("popstate", () => {
    current = parseLocation();
    emit();
  });
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useLauncherRoute(): LauncherRoute {
  return useSyncExternalStore(
    subscribe,
    () => current,
    () => current,
  );
}

export function navigateRoute(
  patch: Partial<LauncherRoute>,
  options?: { replace?: boolean },
) {
  const next = clean({
    ...current,
    unavailable: false,
    invalidScope: false,
    invalidLauncher: false,
    ...(patch.environment !== undefined && { application: "" }),
    ...patch,
  });
  if (typeof window === "undefined") {
    current = next;
    emit();
    return;
  }
  const url = routeURL(next);
  const target = window.location.pathname + window.location.search;
  const same =
    next.unavailable === current.unavailable &&
    next.invalidScope === current.invalidScope &&
    next.invalidLauncher === current.invalidLauncher &&
    next.section === current.section &&
    next.environment === current.environment &&
    next.application === current.application &&
    next.view === current.view &&
    next.sub === current.sub &&
    next.scopeEnv === current.scopeEnv &&
    next.scopeApp === current.scopeApp &&
    next.launcher === current.launcher;
  if (url !== target) {
    window.history[options?.replace ? "replaceState" : "pushState"](
      null,
      "",
      url,
    );
  }
  current = next;
  if (!same) emit();
}
