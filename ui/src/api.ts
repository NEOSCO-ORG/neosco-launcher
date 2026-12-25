import { QueryClient } from "@tanstack/react-query";
export type Session = {
  totp: boolean;
  username: string;
  global: boolean;
  roles: Record<string, string>;
  csrf: string;
  setupRequired: boolean;
  version: string;
};
type AppLabel = { status?: string; key: string; displayName?: string };
export type Environment = {
  apps?: AppLabel[];
  paused?: boolean;
  stableOnly: boolean;
  statusVisible?: boolean;
  group?: string;
  name: string;
  key: string;
  port: number;
};
export type Overview = {
  address: string;
  publicAddress?: string;
  version?: string;
  schema: number;
  firstPort: number;
  lastPort: number;
  blockSize: number;
  environments: Environment[];
};
export const queries = new QueryClient({
  defaultOptions: { queries: { retry: false } },
});
let remoteLauncher = "";
function localRoute(route: string) {
  return (
    route === "session" ||
    route === "login" ||
    route === "setup" ||
    route === "logout" ||
    route === "login-link" ||
    route === "fleet" ||
    route.startsWith("fleet/") ||
    route === "rum" ||
    route === "totp" ||
    route.startsWith("totp/")
  );
}
export function apiURL(route: string) {
  const prefix =
    remoteLauncher && !localRoute(route)
      ? "fleet/proxy/" + encodeURIComponent(remoteLauncher) + "/"
      : "";
  return "/neosco-launcher/api/v1/" + prefix + route;
}
export function setRemoteLauncher(key: string) {
  remoteLauncher = key;
}
export async function switchLauncher(key: string) {
  remoteLauncher = key;
  const predicate = (q: { queryKey: readonly unknown[] }) =>
    q.queryKey[0] !== "session" && q.queryKey[0] !== "fleet-spokes";
  await queries.cancelQueries({ predicate });
  queries.removeQueries({ predicate });
}
export class ApiError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
  }
}
export async function api<T>(
  route: string,
  body?: unknown,
  csrf = "",
  signal?: AbortSignal,
): Promise<T> {
  const url = apiURL(route);
  const proxied = url.includes("/fleet/proxy/");
  const r = await fetch(
    url,
    body === undefined
      ? { signal }
      : {
          method: "POST",
          signal,
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(body),
        },
  );
  if (!r.ok) {
    if (r.status === 401 && route !== "login" && route !== "setup")
      void queries.invalidateQueries({ queryKey: ["session"] });
    const error = await r.json().catch(() => null);
    throw new ApiError(
      error?.code ?? "",
      error?.message ||
        (proxied
          ? "Request failed. Check the remote launcher."
          : "Request failed. Check the local launcher."),
    );
  }
  return r.status === 204 ? (undefined as T) : r.json();
}
export async function refreshSession() {
  await queries.cancelQueries();
  // Unmount the signed-in workspace before dropping its cached queries so
  // active observers cannot immediately refetch with stale or missing cookies.
  queries.setQueryData<Session>(["session"], (current) =>
    current
      ? { ...current, username: "", global: false, roles: {}, csrf: "" }
      : current,
  );
  await new Promise((resolve) => setTimeout(resolve, 0));
  queries.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
  await queries.invalidateQueries({ queryKey: ["session"] });
}
