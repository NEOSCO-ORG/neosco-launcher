import { memo, useEffect, useMemo, useRef, useState } from "react";
import { Box, Layers3, ArrowRight, Search, X } from "lucide-react";
import type { Environment, Session } from "./api";
import { TargetNodeBadge, useLauncherContext } from "./LauncherContext";
import { ModalDialog } from "./ModalDialog";
import { StatusRegion } from "./shared";

const storageKey = "neosco.theme";
type ThemePreference = "light" | "dark" | "system";

function normalizeTheme(value: string | null | undefined): ThemePreference {
  return value === "light" || value === "dark" ? value : "system";
}

function readTheme(): ThemePreference {
  try {
    return normalizeTheme(localStorage.getItem(storageKey));
  } catch {
    // A private browser can disable storage.
  }
  return "system";
}

function syncDesktopTheme(theme: ThemePreference) {
  const host = window as Window & {
    __NEOSCO_DESKTOP_SYNC_THEME__?: (value: ThemePreference) => void;
  };
  host.__NEOSCO_DESKTOP_SYNC_THEME__?.(theme);
}

export function applyTheme(theme: string = readTheme()) {
  const next = normalizeTheme(theme);
  document.documentElement.dataset.theme = next;
  syncDesktopTheme(next);
}

type ChoiceInput = {
  section: string;
  key: string;
  app: string;
  label: string;
  context: string;
  aliases?: string;
  view?: string;
  sub?: string;
  anchor?: string;
};

type Choice = ChoiceInput & {
  idKey: string;
  search: string;
};

const EMPTY_CHOICES: Choice[] = [];

function makeChoice(item: ChoiceInput): Choice {
  return {
    ...item,
    idKey: [
      item.section,
      item.key,
      item.app,
      item.view ?? "",
      item.sub ?? "(section)",
      item.anchor ?? "",
    ].join("\0"),
    search: [
      item.label,
      item.aliases,
      item.context,
      item.app,
      item.key + "/" + item.app,
    ]
      .join(" ")
      .toLowerCase(),
  };
}

export const WorkspaceTools = memo(function WorkspaceTools({
  sections,
  session,
  environments,
  navigate,
}: {
  session: Session;
  sections: string[];
  environments: Environment[];
  navigate: (
    section: string,
    key: string,
    app: string,
    view?: string,
    sub?: string,
  ) => void;
}) {
  const launcher = useLauncherContext();
  const [theme, setTheme] = useState<string>(readTheme);
  const [text, setText] = useState("");
  const [active, highlight] = useState(0);
  const [destination, jumpTo] = useState<string>();
  const [isOpen, setIsOpen] = useState(false);
  useEffect(() => {
    if (!destination) return;
    const panel = document.querySelector(".panel");
    if (!panel) return;
    // Settings above the destination can expand after their requests finish.
    // Hold the selected section in view only until the operator takes over.
    let focused = false;
    const align = () => {
      const target = document.getElementById(destination);
      if (!target) return;
      const first = !focused;
      if (first) {
        target.focus({ preventScroll: true });
        focused = true;
      }
      const bounds = target.getBoundingClientRect();
      if (first || bounds.top < 0 || bounds.bottom > innerHeight)
        target.scrollIntoView({ block: "start" });
    };
    align();
    const observer = new ResizeObserver(align);
    observer.observe(panel);
    const stop = () => jumpTo(undefined);
    const timer = window.setTimeout(stop, 4000);
    const events = [
      "keydown",
      "pointerdown",
      "wheel",
      "touchstart",
      "popstate",
    ];
    for (const type of events)
      window.addEventListener(type, stop, {
        capture: true,
        once: true,
        passive: true,
      });
    return () => {
      observer.disconnect();
      window.clearTimeout(timer);
      for (const type of events) window.removeEventListener(type, stop, true);
    };
  }, [destination]);
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const items = useMemo<Choice[]>(() => {
    if (!isOpen) return EMPTY_CHOICES;
    const canEditRules =
      session.global || Object.values(session.roles).includes("admin");
    const raw: ChoiceInput[] = [
      ...sections.map((section) => ({
        section,
        key: "",
        app: "",
        label: section,
        context: section === "Fleet" ? "Local hub" : "",
        aliases: section === "Fleet" ? "local hub linked spokes" : undefined,
      })),
      ...(session.global
        ? [
            ["Installed runtimes", "java node jdk runtime upgrade", "runtimes"],
            ["Launcher updates", "update version upgrade", "launcher-updates"],
            ["Host service", "restart service startup", "service"],
            ["Diagnostics", "checks troubleshooting", "diagnostics"],
            ["Launcher logs", "log file", "launcher-logs"],
          ].map(([label, aliases, anchor]) => ({
            label,
            aliases,
            anchor,
            section: "Installation",
            context: "Installation",
            app: "",
            key: "",
          }))
        : []),
      ...[
        ["Overview", "overview security events", ""],
        ["Live traffic", "requests events review", "live"],
        ["Analytics", "traffic rules reports", "analytics"],
        ...(canEditRules
          ? [
              ["Security rules", "policies firewall", "rules"],
              ["WAF", "owasp crs signatures exclusions firewall", "waf"],
              ["Blocklist", "bans unban addresses", "bans"],
            ]
          : []),
      ].map(([label, aliases, sub]) => ({
        label,
        aliases,
        sub,
        section: "SecOps",
        context: "SecOps",
        app: "",
        key: "",
      })),
      ...(canEditRules
        ? [
            {
              label: "Country access rules",
              aliases: "allow deny block countries security",
              anchor: "rules-allowCountries",
              section: "SecOps",
              sub: "rules",
              context: "SecOps",
              app: "",
              key: "",
            },
            {
              label: "Error pages",
              aliases: "maintenance page",
              section: "SecOps",
              sub: "pages",
              context: "SecOps",
              app: "",
              key: "",
            },
          ]
        : []),
      ...environments.flatMap((env) => {
        const context = env.name + " · " + env.key;
        return [
          {
            section: "Environments",
            key: env.key,
            app: "",
            label: env.name,
            context: env.key,
          },
          ...(session.global ||
          ["admin", "operator"].includes(session.roles[env.key])
            ? [
                {
                  section: "Environments",
                  key: env.key,
                  app: "",
                  label: "Databases",
                  aliases: "sql database backup query",
                  view: "databases",
                  context,
                },
              ]
            : []),
          ...(session.global || session.roles[env.key] === "admin"
            ? [
                {
                  section: "Environments",
                  key: env.key,
                  app: "",
                  label: "Release sources",
                  aliases: "deploy artifact catalog",
                  view: "sources",
                  context,
                },
              ]
            : []),
          ...(env.apps ?? []).map((app) => ({
            section: "Environments",
            key: env.key,
            app: app.key,
            label: app.displayName || app.key,
            context,
          })),
        ];
      }),
    ];
    return raw.map(makeChoice);
  }, [isOpen, sections, session, environments]);
  const normalizedQuery = text.toLowerCase().trim();
  const choices = useMemo<Choice[]>(() => {
    if (!isOpen) return EMPTY_CHOICES;
    if (!normalizedQuery) return items;
    const words = normalizedQuery.split(/\s+/);
    return items.filter((item) =>
      words.every((word) => item.search.includes(word)),
    );
  }, [isOpen, items, normalizedQuery]);
  const selected = Math.min(active, choices.length - 1);
  const isExpanded = isOpen && choices.length > 0;
  function open() {
    if (!dialog.current || document.querySelector("dialog[open]")) return;
    setText("");
    highlight(0);
    dialog.current.showModal();
    setIsOpen(true);
    input.current?.focus();
  }
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (
        (event.metaKey || event.ctrlKey) &&
        !event.altKey &&
        event.key.toLowerCase() === "k"
      ) {
        event.preventDefault();
        open();
      }
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);
  function choose(i: number) {
    const item = choices[i];
    if (!item) return;
    dialog.current?.close();
    navigate(item.section, item.key, item.app, item.view, item.sub);
    jumpTo(item.anchor);
  }
  return (
    <>
      <button
        type="button"
        onClick={open}
        className="workspace-search"
        title="Search apps and settings (Ctrl or ⌘ K)"
        aria-keyshortcuts="Control+K Meta+K"
      >
        <Search size={16} />
        Search <span>apps &amp; settings</span>
        <kbd>⌘ / Ctrl K</kbd>
      </button>
      <label className="launcher-switch">
        Theme
        <select
          aria-label="Theme"
          value={theme}
          onChange={(event) => {
            const value = normalizeTheme(event.target.value);
            setTheme(value);
            applyTheme(value);
            try {
              localStorage.setItem(storageKey, value);
            } catch {
              /* Use this tab only. */
            }
          }}
        >
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
      </label>
      <ModalDialog
        dialogRef={dialog}
        className="palette"
        ariaLabel="Search workspace"
        onClose={(event) => {
          if (!event.currentTarget.open) {
            setIsOpen(false);
          }
        }}
      >
        <div className="palette-header">
          <TargetNodeBadge />
          {launcher.isRemote && (
            <small className="hint">Fleet always targets the local hub</small>
          )}
        </div>
        <div className="titlebar">
          <input
            ref={input}
            role="combobox"
            aria-label="Find a section, environment or application"
            aria-controls="choices"
            aria-expanded={isExpanded}
            aria-activedescendant={
              isExpanded ? "choice-" + selected : undefined
            }
            placeholder="Search apps, environments and settings"
            value={text}
            onChange={(event) => {
              setText(event.target.value);
              highlight(0);
            }}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing) return;
              if (event.key === "Enter") {
                event.preventDefault();
                choose(selected);
              } else if (
                (event.key === "ArrowUp" || event.key === "ArrowDown") &&
                choices.length
              ) {
                event.preventDefault();
                const next =
                  (selected +
                    (event.key === "ArrowUp" ? -1 : 1) +
                    choices.length) %
                  choices.length;
                highlight(next);
                document
                  .getElementById("choice-" + next)
                  ?.scrollIntoView({ block: "nearest" });
              }
            }}
          />
          <button aria-label="Close" onClick={() => dialog.current?.close()}>
            <X size={16} />
          </button>
        </div>
        <div
          id="choices"
          role="listbox"
          aria-label="Destinations"
          hidden={!isExpanded}
        >
          {isOpen
            ? choices.map((item, i) => (
                <button
                  role="option"
                  type="button"
                  tabIndex={-1}
                  id={"choice-" + i}
                  key={item.idKey}
                  aria-selected={i === selected}
                  onClick={() => choose(i)}
                >
                  {item.app ? (
                    <Box size={15} />
                  ) : item.key ? (
                    <Layers3 size={15} />
                  ) : (
                    <ArrowRight size={15} />
                  )}
                  <span>
                    {item.label}
                    {item.app && item.app !== item.label && (
                      <small> · {item.app}</small>
                    )}
                  </span>
                  <small>{item.context}</small>
                </button>
              ))
            : null}
        </div>
        <StatusRegion as="p">
          {isOpen && !choices.length ? "No matching destinations" : null}
        </StatusRegion>
      </ModalDialog>
    </>
  );
});
