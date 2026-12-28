import {
  createContext,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useLauncherRoute } from "./navigation";

// Keep drafts only for this mounted session. Never persist SQL, rules or credentials.
const Drafts = createContext<Map<string, unknown> | null>(null);
export function SessionDrafts({ children }: { children: ReactNode }) {
  const [store] = useState(() => new Map<string, unknown>());
  return <Drafts.Provider value={store}>{children}</Drafts.Provider>;
}
export function useDraft<T>(...scope: string[]) {
  const store = useContext(Drafts)!;
  const key = JSON.stringify([useLauncherRoute().launcher, ...scope]);
  return useMemo(
    () => ({
      read: () => store.get(key) as T | undefined,
      write: (value: T) => store.set(key, value),
      clear: () => store.delete(key),
    }),
    [store, key],
  );
}
