import { createContext, useContext, type ReactNode } from "react";

export type LauncherContextValue = {
  isRemote: boolean;
  key: string;
  label: string;
  unresolved: boolean;
  offline?: boolean;
  retryConnection?: () => void;
};

const defaultLauncherContext: LauncherContextValue = {
  isRemote: false,
  key: "",
  label: "Local launcher",
  unresolved: false,
};

export const LauncherContext = createContext<LauncherContextValue>(
  defaultLauncherContext,
);

export function LauncherProvider({
  value,
  children,
}: {
  value: LauncherContextValue;
  children: ReactNode;
}) {
  return (
    <LauncherContext.Provider value={value}>
      {children}
    </LauncherContext.Provider>
  );
}

export function useLauncherContext() {
  return useContext(LauncherContext);
}

export function TargetNodeBadge({
  scope = "active",
}: {
  scope?: "active" | "local";
}) {
  const launcher = useLauncherContext();
  if (scope === "local") {
    return (
      <span className="target-node-badge local-hub" data-target-scope="local">
        <i aria-hidden="true" />
        Target: Local hub
      </span>
    );
  }
  return (
    <span
      className={
        launcher.isRemote
          ? "target-node-badge remote"
          : "target-node-badge local-target"
      }
      data-target-scope={launcher.isRemote ? "remote" : "local"}
    >
      <i aria-hidden="true" />
      {launcher.isRemote
        ? `Target: ${launcher.label}`
        : "Target: Local launcher"}
    </span>
  );
}
