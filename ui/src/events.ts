import { useEffect } from "react";
import { apiURL, queries } from "./api";

// The engine sends one invalidation event after each successful mutation.
// Reconnect when the active launcher changes; the SSE cursor lets the server
// replay changes missed during the short stream window.
export function useLauncherEvents(launcherKey: string) {
  useEffect(() => {
    let timer: number | undefined;
    const refresh = () => {
      if (timer !== undefined) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        void queries.invalidateQueries();
      }, 60);
    };
    const stream = new EventSource(apiURL("events"));
    stream.onmessage = refresh;
    stream.onerror = () => {
      if (stream.readyState === EventSource.CLOSED) {
        void queries.invalidateQueries({ queryKey: ["session"] });
      }
    };
    return () => {
      stream.close();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [launcherKey]);
}
