import { Box, ChevronDown, ChevronRight } from "lucide-react";
import { useState } from "react";
import type { Environment } from "./api";
import { navigateRoute, routeURL, useLauncherRoute } from "./navigation";
import { useAccessibleDescription } from "./shared";

export function AppDirectory({ env }: { env: Environment }) {
  const route = useLauncherRoute();
  const [expanded, setExpanded] = useState(true);
  const envContext = useAccessibleDescription();
  if (!env.apps?.length) return null;
  const count = env.apps.length;
  return (
    <div className="app-directory">
      <span className="sr-only" {...envContext.descriptionProps}>
        in {env.name}
      </span>
      <button
        type="button"
        className="directory-toggle"
        aria-expanded={expanded}
        aria-controls={"children-" + env.key}
        onClick={() => setExpanded(!expanded)}
      >
        {expanded ? (
          <ChevronDown size={14} aria-hidden />
        ) : (
          <ChevronRight size={14} aria-hidden />
        )}
        {count} {count === 1 ? "app" : "apps"}{" "}
        <span className="sr-only">for {env.name}</span>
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
                {...envContext.controlProps}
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
                  <>
                    {" "}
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
                  </>
                )}
                {displayName && displayName !== key && (
                  <>
                    {" "}
                    <code>{key}</code>
                  </>
                )}
              </a>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
