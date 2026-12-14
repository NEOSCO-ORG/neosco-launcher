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
export type Environment = {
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
  schema: number;
  blockSize: number;
  environments: Environment[];
};
export const queries = new QueryClient({
  defaultOptions: { queries: { retry: false } },
});
export async function api<T>(
  route: string,
  body?: unknown,
  csrf = "",
  signal?: AbortSignal,
): Promise<T> {
  const r = await fetch(
    "/neosco-launcher/api/v1/" + route,
    body === undefined
      ? {}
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
    throw new Error(
      error?.message || "Request failed. Check the local launcher.",
    );
  }
  return r.status === 204 ? (undefined as T) : r.json();
}
export async function refreshSession() {
  await queries.cancelQueries();
  queries.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
  await queries.invalidateQueries({ queryKey: ["session"] });
}
