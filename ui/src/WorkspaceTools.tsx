import { useEffect, useRef, useState } from "react";
import { Box, Layers3, ArrowRight, Search, X } from "lucide-react";
import type { Environment } from "./api";

const storageKey = "neosco.theme";
function readTheme() {
  try {
    const value = localStorage.getItem(storageKey);
    if (value === "light" || value === "dark") return value;
  } catch {
    // A private browser can disable storage.
  }
  return "system";
}

export function applyTheme(theme = readTheme()) {
  document.documentElement.dataset.theme = theme;
}

export function WorkspaceTools({
  sections,
  environments,
  navigate,
}: {
  sections: string[];
  environments: Environment[];
  navigate: (section: string, key: string, app: string) => void;
}) {
  const [theme, setTheme] = useState<string>(readTheme);
  const [text, setText] = useState("");
  const [active, highlight] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const words = text.toLowerCase().trim().split(/\s+/);
  const choices = [
    ...sections.map((section) => ({
      section,
      key: "",
      app: "",
      label: section,
      context: "",
    })),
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
        ...(env.apps ?? []).map((app) => ({
          section: "Environments",
          key: env.key,
          app: app.key,
          label: app.displayName || app.key,
          context,
        })),
      ];
    }),
  ].filter((item) => {
    const match = [
      item.label,
      item.context,
      item.app,
      item.key + "/" + item.app,
    ]
      .join(" ")
      .toLowerCase();
    return words.every((word) => match.includes(word));
  });
  const selected = Math.min(active, choices.length - 1);
  function open() {
    if (document.querySelector("dialog[open]")) return;
    setText("");
    highlight(0);
    dialog.current?.showModal();
    input.current?.focus();
  }
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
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
    navigate(item.section, item.key, item.app);
  }
  return (
    <>
      <button
        type="button"
        onClick={open}
        className="workspace-search"
        aria-label="Search workspace"
        title="Search workspace (Ctrl or ⌘ K)"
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
            const value = event.target.value;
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
      <dialog ref={dialog} className="palette" aria-label="Search workspace">
        <div className="titlebar">
          <input
            ref={input}
            role="combobox"
            aria-label="Find a section, environment or application"
            aria-controls="choices"
            aria-expanded="true"
            aria-activedescendant={
              choices.length ? "choice-" + selected : undefined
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
        <div id="choices" role="listbox" aria-label="Destinations">
          {choices.map((item, i) => (
            <button
              role="option"
              type="button"
              tabIndex={-1}
              id={"choice-" + i}
              key={item.section + "/" + item.key + "/" + item.app}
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
          ))}
        </div>
        {!choices.length && <p role="status">No matching destinations</p>}
      </dialog>
    </>
  );
}
