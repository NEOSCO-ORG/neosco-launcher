import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, apiURL, type Session } from "./api";
import { useLauncherRoute } from "./navigation";

type Config = { enabled: boolean; version?: string };
type BrowserEvent = {
  kind: "pageview" | "web_vital" | "error" | "request" | "interaction";
  name: string;
  detail?: string;
  value?: number;
  durationMs?: number;
  status?: number;
};

const sessionKey = "neosco.rum.session";

function sanitizeName(value: string) {
  const cleaned = value.replace(/[^A-Za-z0-9/_.-]/g, "-").slice(0, 200);
  return cleaned || "/";
}

function safeDetail(value: string) {
  const cleaned = value.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 40);
  return cleaned || "Error";
}

function readSessionID() {
  try {
    const existing = sessionStorage.getItem(sessionKey);
    if (existing && /^[A-Za-z0-9_-]{8,64}$/.test(existing)) return existing;
    const created =
      typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : "rum-" +
          Math.random().toString(36).slice(2) +
          Date.now().toString(36);
    sessionStorage.setItem(sessionKey, created);
    return created;
  } catch {
    return (
      "rum-" + Math.random().toString(36).slice(2) + Date.now().toString(36)
    );
  }
}

function createCollector(csrf: string) {
  let stopped = false;
  let ready = true;
  const session = readSessionID();
  const queue: BrowserEvent[] = [];
  let flushTimer: number | undefined;
  let cls = 0;
  let clsReported = false;
  let longTasks = 0;

  const schedule = (delay = 5000) => {
    if (flushTimer === undefined && !stopped) {
      flushTimer = window.setTimeout(flush, delay);
    }
  };
  const flush = () => {
    if (flushTimer !== undefined) {
      window.clearTimeout(flushTimer);
      flushTimer = undefined;
    }
    if (stopped || !ready || queue.length === 0) return;
    const events = queue.splice(0, 32);
    ready = false;
    void fetch(apiURL("rum"), {
      method: "POST",
      keepalive: true,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ session, events }),
    })
      .catch(() => {
        /* Browser RUM never affects console behavior. */
      })
      .finally(() => {
        ready = true;
        if (!stopped && queue.length > 0) schedule(500);
      });
  };
  const push = (event: BrowserEvent) => {
    if (stopped) return;
    if (queue.length >= 64) queue.shift();
    queue.push(event);
    if (queue.length >= 16) flush();
    else schedule();
  };
  const pageview = () => {
    push({ kind: "pageview", name: sanitizeName(location.pathname) });
  };

  const observers: PerformanceObserver[] = [];
  const observe = (
    type: string,
    callback: (entries: PerformanceEntryList) => void,
  ) => {
    if (typeof PerformanceObserver === "undefined") return;
    try {
      const observer = new PerformanceObserver((list) =>
        callback(list.getEntries()),
      );
      observer.observe({ type, buffered: true });
      observers.push(observer);
    } catch {
      /* Unsupported entry type. */
    }
  };
  try {
    const navigation = performance.getEntriesByType("navigation")[0] as
      PerformanceNavigationTiming | undefined;
    if (navigation) {
      if (navigation.responseStart > 0) {
        push({
          kind: "web_vital",
          name: "ttfb",
          value: Math.max(0, navigation.responseStart - navigation.startTime),
        });
      }
      if (navigation.domContentLoadedEventEnd > 0) {
        push({
          kind: "web_vital",
          name: "dcl",
          value: Math.max(
            0,
            navigation.domContentLoadedEventEnd - navigation.startTime,
          ),
        });
      }
    }
  } catch {
    /* Navigation timing unavailable. */
  }
  observe("largest-contentful-paint", (entries) => {
    const last = entries[entries.length - 1];
    if (last) {
      push({
        kind: "web_vital",
        name: "lcp",
        value: Math.max(0, last.startTime),
      });
    }
  });
  observe("layout-shift", (entries) => {
    for (const entry of entries) {
      const shift = entry as PerformanceEntry & {
        value?: number;
        hadRecentInput?: boolean;
      };
      if (!shift.hadRecentInput && typeof shift.value === "number") {
        cls += shift.value;
      }
    }
  });
  observe("first-input", (entries) => {
    const first = entries[0] as
      (PerformanceEntry & { processingStart?: number }) | undefined;
    if (first) {
      push({
        kind: "web_vital",
        name: "fid",
        value: Math.max(
          0,
          (first.processingStart ?? first.startTime) - first.startTime,
        ),
      });
    }
  });
  observe("longtask", (entries) => {
    for (const entry of entries) {
      if (entry.duration >= 50 && longTasks < 10) {
        longTasks++;
        push({
          kind: "web_vital",
          name: "longtask",
          value: Math.min(entry.duration, 3600000),
        });
      }
    }
  });

  const reportCLS = () => {
    if (!clsReported && cls > 0) {
      clsReported = true;
      push({ kind: "web_vital", name: "cls", value: cls });
    }
  };
  const onVisibility = () => {
    if (document.visibilityState === "hidden") {
      reportCLS();
      flush();
    }
  };
  document.addEventListener("visibilitychange", onVisibility);

  const onError = (event: ErrorEvent) => {
    if (!event.error) return;
    const name =
      event.error instanceof Error && event.error.name
        ? event.error.name
        : "Error";
    push({
      kind: "error",
      name: sanitizeName(location.pathname),
      detail: safeDetail(name),
    });
  };
  const onRejection = (event: PromiseRejectionEvent) => {
    const reason = event.reason as { name?: unknown } | undefined;
    const name =
      reason && typeof reason === "object" && typeof reason.name === "string"
        ? reason.name
        : "Rejection";
    push({
      kind: "error",
      name: sanitizeName(location.pathname),
      detail: safeDetail(name),
    });
  };
  window.addEventListener("error", onError);
  window.addEventListener("unhandledrejection", onRejection);

  const originalFetch = window.fetch;
  const trackedFetch = function (
    this: unknown,
    input: RequestInfo | URL,
    init?: RequestInit,
  ) {
    const started = performance.now();
    let url: URL | undefined;
    let method = "GET";
    try {
      const raw =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.href
            : input.url;
      url = new URL(raw, location.href);
      method = (
        init?.method ??
        (typeof input === "object" && "method" in input ? input.method : "GET")
      ).toUpperCase();
    } catch {
      url = undefined;
    }
    const tracked =
      !!url &&
      url.origin === location.origin &&
      url.pathname.startsWith("/neosco-launcher/") &&
      !url.pathname.endsWith("/api/v1/rum") &&
      !url.pathname.endsWith("/api/v1/events") &&
      !url.pathname.includes("/traffic/events");
    const result = originalFetch.call(window, input, init);
    if (!tracked || !url) return result;
    const path = sanitizeName(url.pathname);
    const detail = safeDetail(method);
    result
      .then((response) => {
        const duration = performance.now() - started;
        if (response.status >= 400 || duration >= 1500) {
          push({
            kind: "request",
            name: path,
            detail,
            durationMs: Math.min(duration, 3600000),
            status: response.status,
          });
        }
      })
      .catch((error) => {
        if (error instanceof DOMException && error.name === "AbortError")
          return;
        const duration = performance.now() - started;
        push({
          kind: "request",
          name: path,
          detail,
          durationMs: Math.min(duration, 3600000),
          status: 0,
        });
      });
    return result;
  } as typeof window.fetch;
  window.fetch = trackedFetch;

  const stop = () => {
    stopped = true;
    if (flushTimer !== undefined) window.clearTimeout(flushTimer);
    document.removeEventListener("visibilitychange", onVisibility);
    window.removeEventListener("error", onError);
    window.removeEventListener("unhandledrejection", onRejection);
    if (window.fetch === trackedFetch) window.fetch = originalFetch;
    for (const observer of observers) observer.disconnect();
    queue.length = 0;
  };
  return { pageview, stop };
}

export function useLauncherRum(session: Session) {
  const route = useLauncherRoute();
  const config = useQuery({
    queryKey: ["rum-config", session.username],
    queryFn: ({ signal }) => api<Config>("rum", undefined, "", signal),
    refetchInterval: 60000,
    enabled: !!session.username,
  });
  const enabled = !!config.data?.enabled;
  const collector = useRef<ReturnType<typeof createCollector> | null>(null);
  useEffect(() => {
    if (!enabled) return;
    const active = createCollector(session.csrf);
    collector.current = active;
    return () => {
      active.stop();
      if (collector.current === active) collector.current = null;
    };
  }, [enabled, session.csrf]);
  useEffect(() => {
    if (!enabled) return;
    collector.current?.pageview();
  }, [
    enabled,
    route.section,
    route.environment,
    route.application,
    route.view,
    route.sub,
    route.scopeEnv,
    route.scopeApp,
    route.launcher,
  ]);
  return enabled;
}
