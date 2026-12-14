import { useState, useRef } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Box,
  ChevronRight,
  KeyRound,
  Layers3,
  LogOut,
  Monitor,
  Plus,
  Server,
  X,
} from "lucide-react";
import {
  api,
  queries,
  refreshSession,
  type Session,
  type Overview,
} from "./api";
import { Brand, Local, Feedback } from "./shared";
function NewEnvironment({ csrf }: { csrf: string }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState("");
  const [custom, setCustom] = useState<string>();
  const key =
    custom ??
    name
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^[^a-z]+/, "")
      .slice(0, 40);
  const create = useMutation({
    mutationFn: () => api("environments", { key, name }, csrf),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["overview"] });
      dialog.current?.close();
    },
  });
  return (
    <>
      <button
        className="primary"
        onClick={() => {
          create.reset();
          setName("");
          setCustom(undefined);
          dialog.current?.showModal();
        }}
      >
        <Plus size={17} />
        New environment
      </button>
      <dialog
        ref={dialog}
        aria-labelledby="new-title"
        onCancel={(e) => {
          if (create.isPending) e.preventDefault();
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <div className="flex items-center justify-between">
            <h2 id="new-title">New environment</h2>
            <button
              type="button"
              aria-label="Close"
              disabled={create.isPending}
              onClick={() => dialog.current?.close()}
            >
              <X size={18} />
            </button>
          </div>
          <label>
            Display name
            <input
              required
              autoFocus
              maxLength={80}
              placeholder="Local testing"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label>
            Environment key
            <input
              required
              pattern="[a-z][a-z0-9\-]*"
              maxLength={40}
              value={key}
              onChange={(e) => setCustom(e.target.value)}
              placeholder="local-testing"
            />
          </label>
          <p className="hint">
            Use a lowercase key starting with a letter. A block of 16 ports will
            be reserved for this environment.
          </p>
          <Feedback error={create.error} />
          <button className="primary" disabled={create.isPending}>
            Create environment
          </button>
        </form>
      </dialog>
    </>
  );
}
export function Workspace({ session }: { session: Session }) {
  const [settings, setSettings] = useState(false);
  const logout = useMutation({
    mutationFn: () => api("logout", {}, session.csrf),
    onSuccess: refreshSession,
  });
  const { data, error } = useQuery({
    queryKey: ["overview", session.username],
    queryFn: () => api<Overview>("overview"),
  });
  return (
    <div className="workspace">
      <aside className="side">
        <Brand />
        <nav>
          <button
            aria-current={!settings ? "page" : undefined}
            onClick={() => setSettings(false)}
          >
            <Layers3 size={18} />
            Environments
          </button>
          <button
            aria-current={settings ? "page" : undefined}
            onClick={() => setSettings(true)}
          >
            <Server size={18} />
            Installation
          </button>
        </nav>
        <div className="account">
          <KeyRound size={16} />
          <strong>{session.username}</strong>
          <button
            onClick={() => logout.mutate()}
            aria-label="Sign out"
            title="Sign out"
          >
            <LogOut size={17} />
          </button>
        </div>
      </aside>
      <main>
        <header>
          <div className="flex gap-2 items-center">
            <Monitor size={16} />
            Local launcher
            <ChevronRight size={14} />
            {settings ? "Installation" : "Environments"}
          </div>
          <Local />
        </header>
        <div className="panel">
          <Feedback error={error ?? logout.error} />
          {data &&
            (settings ? (
              <>
                <h1>Installation</h1>
                <p>Active configuration for this launcher.</p>
                <dl>
                  {Object.entries({
                    Version: session.version,
                    "Admin listener": data.address,
                    Database: "SQLite · schema " + data.schema,
                    "Environment port block": data.blockSize + " ports",
                    "Signed in as": session.username,
                  }).map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd>{v}</dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : (
              <>
                <div className="titlebar">
                  <h1>Environments</h1>
                  <NewEnvironment csrf={session.csrf} />
                </div>
                <p>Local workspaces and their reserved port ranges.</p>
                {data.environments.length === 0 ? (
                  <div className="empty">
                    <Box size={38} />
                    <h2>No environments yet</h2>
                    <p>Create your first environment to reserve its ports.</p>
                  </div>
                ) : (
                  <div className="rows">
                    {data.environments.map((e) => (
                      <div key={e.key} className="env">
                        <div className="badge">
                          <Layers3 size={21} />
                        </div>
                        <div>
                          <h3>{e.name}</h3>
                          <code>{e.key}</code>
                        </div>
                        <span>
                          Ports {e.port}–{e.port + data.blockSize - 1}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </>
            ))}
        </div>
      </main>
    </div>
  );
}
