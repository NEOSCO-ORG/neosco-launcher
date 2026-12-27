import { useCallback, useEffect, useRef, useState } from "react";
import { apiURL, queries } from "./api";

export type SSEStreamStatus =
  "connecting" | "connected" | "reconnecting" | "offline" | "unauthorized";

export type SSEStreamState = {
  status: SSEStreamStatus;
  backoffMs: number;
  lastConnectedAt: number | null;
  reconnect: () => void;
};

export type SSEMessage = {
  id: string;
  event: string;
  data: string;
};

export type SSEStreamOptions = {
  route: string;
  resetKey?: string;
  initialStatus?: SSEStreamStatus;
  silentCleanEnd?: boolean;
  onMessage?: (message: SSEMessage) => void;
  isRollover?: (message: SSEMessage) => boolean;
  onReconnectAfterInterrupt?: () => void;
  onInterrupt?: () => void;
  onUnauthorized?: () => void;
};

export type LauncherEventStatus =
  "connected" | "reconnecting" | "offline" | "unauthorized";

export type LauncherEventState = {
  status: LauncherEventStatus;
  backoffMs: number;
  lastConnectedAt: number | null;
  reconnect: () => void;
};

// Read an authenticated SSE stream through fetch so cleanup can abort cleanly
// without browser auto-reconnect console errors, while supporting Last-Event-ID
// replay, exponential backoff, visibility/online handling, HTTP 401 detection,
// and manual reconnect().
export function useSSEStream({
  route,
  resetKey = "",
  initialStatus = "connecting",
  silentCleanEnd = false,
  onMessage,
  isRollover,
  onReconnectAfterInterrupt,
  onInterrupt,
  onUnauthorized,
}: SSEStreamOptions): SSEStreamState {
  const [state, setState] = useState<Omit<SSEStreamState, "reconnect">>({
    status: initialStatus,
    backoffMs: 1500,
    lastConnectedAt: null,
  });
  const callbacksRef = useRef({
    onMessage,
    isRollover,
    onReconnectAfterInterrupt,
    onInterrupt,
    onUnauthorized,
  });
  callbacksRef.current = {
    onMessage,
    isRollover,
    onReconnectAfterInterrupt,
    onInterrupt,
    onUnauthorized,
  };
  const reconnectRef = useRef<() => void>(() => {});
  const reconnect = useCallback(() => {
    reconnectRef.current();
  }, []);

  useEffect(() => {
    let stopped = false;
    let retry: number | undefined;
    let lastEventId = "";
    let interrupted = false;
    let backoffMs = 1500;
    let failures = 0;
    let rapidCleanEnds = 0;
    let waitingForVisible = false;
    let manualReconnect = false;
    let currentAttempt: AbortController | undefined;
    const controller = new AbortController();

    setState({
      status: initialStatus,
      backoffMs: 1500,
      lastConnectedAt: null,
    });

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
      rapidCleanEnds = 0;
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
      let receivedBlock = false;
      const startedAt = Date.now();
      try {
        const response = await fetch(apiURL(route), {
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
          callbacksRef.current.onUnauthorized?.();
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
          callbacksRef.current.onReconnectAfterInterrupt?.();
        }
        reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!stopped) {
          const { value, done } = await reader.read();
          if (value) {
            buffer += decoder
              .decode(value, { stream: true })
              .replace(/\r\n/g, "\n");
            let boundary = buffer.indexOf("\n\n");
            while (boundary >= 0) {
              const block = buffer.slice(0, boundary);
              buffer = buffer.slice(boundary + 2);
              boundary = buffer.indexOf("\n\n");
              if (block.length > 0) receivedBlock = true;
              let id = "";
              let event = "";
              const dataLines: string[] = [];
              for (const line of block.split("\n")) {
                if (line.startsWith("id:")) id = line.slice(3).trim();
                else if (line.startsWith("event:"))
                  event = line.slice(6).trim();
                else if (line.startsWith("data:")) {
                  const raw = line.slice(5);
                  dataLines.push(raw.startsWith(" ") ? raw.slice(1) : raw);
                }
              }
              if (id) lastEventId = id;
              const data = dataLines.join("\n");
              if (data) {
                const message: SSEMessage = { id, event, data };
                if (callbacksRef.current.isRollover?.(message)) {
                  rolledOver = true;
                }
                callbacksRef.current.onMessage?.(message);
              }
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
          rapidCleanEnds = 0;
          void connect();
          return;
        }
        if (unauthorized) {
          scheduleReconnect(5000);
          return;
        }
        const elapsedMs = Date.now() - startedAt;
        const cleanRollover =
          streamEnded &&
          (rolledOver ||
            (silentCleanEnd && (receivedBlock || elapsedMs >= 500)));
        if (cleanRollover && rapidCleanEnds < 5) {
          rapidCleanEnds = elapsedMs < 500 ? rapidCleanEnds + 1 : 0;
          backoffMs = 1500;
          failures = 0;
          scheduleReconnect(0);
          return;
        }
        rapidCleanEnds = 0;
        if (!interrupted) {
          interrupted = true;
          callbacksRef.current.onInterrupt?.();
        }
        failures += 1;
        const delay = backoffMs;
        backoffMs = Math.min(backoffMs * 2, 30000);
        const nextStatus: SSEStreamStatus =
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
    };
  }, [route, resetKey, initialStatus, silentCleanEnd]);

  return { ...state, reconnect };
}

let paused = false;

export function setLauncherEventsPaused(value: boolean) {
  paused = value;
}

// The engine sends one invalidation event after each successful mutation.
// Read the SSE stream through fetch so cleanup can abort it without browser
// auto-reconnect console errors, and reconnect for the active launcher with the
// last event ID to replay changes missed during the short stream window.
export function useLauncherEvents(launcherKey: string): LauncherEventState {
  const refreshTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    paused = false;
    return () => {
      if (refreshTimerRef.current !== undefined) {
        window.clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = undefined;
      }
    };
  }, [launcherKey]);

  const refresh = useCallback(() => {
    if (paused || refreshTimerRef.current !== undefined) return;
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = undefined;
      if (!paused) void queries.invalidateQueries();
    }, 60);
  }, []);

  const stream = useSSEStream({
    route: "events",
    resetKey: launcherKey,
    initialStatus: "connected",
    onMessage: (message) => {
      if (message.data.includes('"type":"change"')) refresh();
    },
    isRollover: (message) => message.data.includes('"type":"rollover"'),
    onReconnectAfterInterrupt: refresh,
    onInterrupt: () => {
      if (!paused) {
        void queries.invalidateQueries({ queryKey: ["overview"] });
        void queries.invalidateQueries({ queryKey: ["apps"] });
      }
    },
  });

  return {
    ...stream,
    status: stream.status === "connecting" ? "connected" : stream.status,
  };
}
