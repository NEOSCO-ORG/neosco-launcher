import { Box, ChevronDown, ChevronRight } from "lucide-react";
import { useState } from "react";
import type { Environment } from "./api";
import { navigateRoute, routeURL, useLauncherRoute } from "./navigation";

export function AppDirectory({ env }: { env: Environment }) {
  const route = useLauncherRoute();
  const [expanded, setExpanded] = useState(true);
  if (!env.apps?.length) return null;
  const count = env.apps.length;
  return (
    <div className="app-directory">
      <button
        className="directory-toggle"
        aria-expanded={expanded}
        aria-controls={"children-" + env.key}
        aria-label={
          (expanded ? "Collapse" : "Expand") +
          " " +
          count +
          " " +
          (count === 1 ? "app" : "apps") +
          " for " +
          env.name
        }
        onClick={() => setExpanded(!expanded)}
      >
        {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        {count} {count === 1 ? "app" : "apps"}
      </button>
      <ul id={"children-" + env.key} hidden={!expanded}>
        {env.apps.map(({ key, displayName, status }) => {
          const target = {
            ...route,
            section: "Environments",
            environment: env.key,
            application: key,
            view: "",
          };
          return (
            <li key={key}>
              <a
                href={routeURL(target)}
                aria-label={
                  "Manage " +
                  (displayName || key) +
                  (status ? " · " + status : "") +
                  (displayName && displayName !== key ? " " + key : "") +
                  " in " +
                  env.name
                }
                onClick={(event) => {
                  if (
                    event.button ||
                    event.ctrlKey ||
                    event.metaKey ||
                    event.shiftKey ||
                    event.altKey
                  )
                    return;
                  event.preventDefault();
                  navigateRoute(target);
                }}
              >
                <Box size={14} aria-hidden />
                <span>{displayName || key}</span>
                {status && (
                  <small
                    className={
                      status === "Running"
                        ? "hint"
                        : status === "Stopped"
                          ? ""
                          : "warning"
                    }
                  >
                    · {status}
                  </small>
                )}
                {displayName && displayName !== key && <code>{key}</code>}
              </a>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
