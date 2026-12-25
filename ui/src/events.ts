import { useCallback, useEffect, useRef, useState } from "react";
import { apiURL, queries } from "./api";

export type LauncherEventStatus =
  "connected" | "reconnecting" | "offline" | "unauthorized";

export type LauncherEventState = {
  status: LauncherEventStatus;
  backoffMs: number;
  lastConnectedAt: number | null;
  reconnect: () => void;
};

let paused = false;

export function setLauncherEventsPaused(value: boolean) {
  paused = value;
}

// The engine sends one invalidation event after each successful mutation.
// Read the SSE stream through fetch so cleanup can abort it without browser
// auto-reconnect console errors, and reconnect for the active launcher with the
// last event ID to replay changes missed during the short stream window.
export function useLauncherEvents(launcherKey: string): LauncherEventState {
  const [state, setState] = useState<Omit<LauncherEventState, "reconnect">>({
    status: "connected",
    backoffMs: 1500,
    lastConnectedAt: null,
  });
  const reconnectRef = useRef<() => void>(() => {});
  const reconnect = useCallback(() => {
    reconnectRef.current();
  }, []);

  useEffect(() => {
    paused = false;
    let stopped = false;
    let retry: number | undefined;
    let refreshTimer: number | undefined;
    let lastEventId = "";
    let interrupted = false;
    let backoffMs = 1500;
    let failures = 0;
    let waitingForVisible = false;
    let manualReconnect = false;
    let currentAttempt: AbortController | undefined;
    const controller = new AbortController();

    setState({
      status: "connected",
      backoffMs: 1500,
      lastConnectedAt: null,
    });

    const refresh = () => {
      if (paused || refreshTimer !== undefined) return;
      refreshTimer = window.setTimeout(() => {
        refreshTimer = undefined;
        if (!paused) void queries.invalidateQueries();
      }, 60);
    };
    const scheduleReconnect = (delayMs: number) => {
      if (stopped) return;
      if (document.visibilityState === "hidden") {
        waitingForVisible = true;
        return;
      }
      if (retry !== undefined) window.clearTimeout(retry);
      retry = window.setTimeout(() => {
        retry = undefined;
        void connect();
      }, delayMs);
    };
    const triggerReconnect = () => {
      if (stopped) return;
      waitingForVisible = false;
      backoffMs = 1500;
      failures = 0;
      if (retry !== undefined) {
        window.clearTimeout(retry);
        retry = undefined;
      }
      setState((prev) =>
        prev.status === "connected"
          ? prev
          : { ...prev, status: "reconnecting", backoffMs: 1500 },
      );
      if (currentAttempt) {
        manualReconnect = true;
        currentAttempt.abort();
      } else {
        void connect();
      }
    };
    reconnectRef.current = triggerReconnect;

    const onVisibility = () => {
      if (
        document.visibilityState === "visible" &&
        waitingForVisible &&
        !stopped
      ) {
        waitingForVisible = false;
        backoffMs = 1500;
        void connect();
      }
    };
    const onOffline = () => {
      if (stopped) return;
      setState((prev) => ({ ...prev, status: "offline" }));
    };
    const onOnline = () => {
      if (stopped) return;
      triggerReconnect();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("offline", onOffline);
    window.addEventListener("online", onOnline);
    const connect = async () => {
      if (stopped) return;
      const attempt = new AbortController();
      currentAttempt = attempt;
      const abort = () => attempt.abort();
      controller.signal.addEventListener("abort", abort, { once: true });
      let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
      let unauthorized = false;
      let rolledOver = false;
      let streamEnded = false;
      try {
        const response = await fetch(apiURL("events"), {
          signal: attempt.signal,
          headers: lastEventId ? { "Last-Event-ID": lastEventId } : undefined,
        });
        if (response.status === 401) {
          unauthorized = true;
          setState((prev) => ({
            ...prev,
            status: "unauthorized",
            backoffMs: 5000,
          }));
          void queries.invalidateQueries({ queryKey: ["session"] });
          return;
        }
        if (!response.ok || !response.body) throw new Error("event stream");
        backoffMs = 1500;
        failures = 0;
        setState({
          status: "connected",
          backoffMs: 1500,
          lastConnectedAt: Date.now(),
        });
        if (interrupted) {
          interrupted = false;
          refresh();
        }
        reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!stopped) {
          const { value, done } = await reader.read();
          if (value) {
            buffer += decoder.decode(value, { stream: true });
            let boundary = buffer.indexOf("\n\n");
            while (boundary >= 0) {
              const block = buffer.slice(0, boundary);
              buffer = buffer.slice(boundary + 2);
              boundary = buffer.indexOf("\n\n");
              let id = "";
              let data = "";
              for (const line of block.split("\n")) {
                if (line.startsWith("id:")) id = line.slice(3).trim();
                else if (line.startsWith("data:")) data += line.slice(5).trim();
              }
              if (id) lastEventId = id;
              if (data.includes('"type":"change"')) refresh();
              if (data.includes('"type":"rollover"')) rolledOver = true;
            }
          }
          if (done) {
            streamEnded = true;
            break;
          }
        }
      } catch {
        if (stopped) return;
      } finally {
        controller.signal.removeEventListener("abort", abort);
        if (currentAttempt === attempt) currentAttempt = undefined;
        if (reader) {
          try {
            await reader.cancel();
          } catch {
            // Stream may already be closed or aborted.
          }
          try {
            reader.releaseLock();
          } catch {
            // Ignore lock release errors on closed streams.
          }
        }
        attempt.abort();
      }
      if (!stopped) {
        if (manualReconnect) {
          manualReconnect = false;
          backoffMs = 1500;
          failures = 0;
          void connect();
          return;
        }
        if (unauthorized) {
          scheduleReconnect(5000);
          return;
        }
        if (rolledOver && streamEnded) {
          backoffMs = 1500;
          failures = 0;
          scheduleReconnect(0);
          return;
        }
        if (!interrupted && !paused) {
          interrupted = true;
          void queries.invalidateQueries({ queryKey: ["overview"] });
          void queries.invalidateQueries({ queryKey: ["apps"] });
        }
        failures += 1;
        const delay = backoffMs;
        backoffMs = Math.min(backoffMs * 2, 30000);
        const nextStatus: LauncherEventStatus =
          (typeof navigator !== "undefined" && navigator.onLine === false) ||
          failures >= 3
            ? "offline"
            : "reconnecting";
        setState((prev) => ({
          ...prev,
          status: nextStatus,
          backoffMs: delay,
        }));
        scheduleReconnect(delay);
      }
    };
    void connect();
    return () => {
      stopped = true;
      reconnectRef.current = () => {};
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("online", onOnline);
      controller.abort();
      if (retry !== undefined) window.clearTimeout(retry);
      if (refreshTimer !== undefined) window.clearTimeout(refreshTimer);
    };
  }, [launcherKey]);

  return { ...state, reconnect };
}
