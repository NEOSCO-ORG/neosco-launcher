import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { Feedback } from "./shared";

type Runtime = { name: "java" | "node"; version?: string; path: string };
const title = (item: Runtime) =>
  (item.name === "java" ? "Java" : "Node.js") +
  " " +
  (item.version ?? "· version unknown");
function useInventory() {
  return useQuery({
    queryKey: ["runtimes"],
    queryFn: () => api<Runtime[]>("runtimes"),
    staleTime: 30000,
  });
}
export function Executable({ path }: { path?: string }) {
  const runtime = useRef<HTMLInputElement>(null);
  const { data, error } = useInventory();
  return (
    <>
      {!!data?.length && (
        <label>
          Installed runtime
          <select
            defaultValue=""
            onChange={(e) => {
              if (runtime.current) runtime.current.value = e.target.value;
              e.target.value = "";
            }}
          >
            <option value="">Choose an executable to fill the path</option>
            {data.map((item) => (
              <option key={item.path} value={item.path}>
                {title(item)} · {item.path}
              </option>
            ))}
          </select>
        </label>
      )}
      <Feedback error={error} />
      <label>
        Executable
        <input
          ref={runtime}
          required
          name="path"
          defaultValue={path}
          placeholder="Absolute path to a trusted executable"
        />
      </label>
    </>
  );
}
export function RuntimeList({ session }: { session: Session }) {
  const { data, error, refetch, isFetching } = useInventory();
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="runtimes" tabIndex={-1}>
          Installed runtimes
        </h2>
        <button disabled={isFetching} onClick={() => void refetch()}>
          Rescan
        </button>
      </div>
      <p>
        Version labels come from local installation metadata. Verify the path
        before selecting a runtime.
      </p>
      <Install session={session} />
      <Feedback error={error} />
      {data?.length === 0 && (
        <span>
          No Java or Node.js installations found. You can still enter a custom
          executable.
        </span>
      )}
      {data?.map((item) => (
        <div className="release" key={item.path}>
          <strong>{title(item)}</strong>
          <code>{item.path}</code>
        </div>
      ))}
    </section>
  );
}
export function RuntimeEditor({
  session,
  environment,
  app,
  path,
}: {
  session: Session;
  environment: string;
  app: string;
  path: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const save = useMutation({
    mutationFn: (form: FormData) =>
      api(
        "environments/" + environment + "/apps/" + app + "/runtime",
        { path: form.get("path") },
        session.csrf,
      ),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["apps", environment] });
      ref.current?.close();
    },
  });
  return (
    <>
      <button
        onClick={() => {
          save.reset();
          ref.current?.showModal();
        }}
      >
        Runtime
      </button>
      <dialog
        ref={ref}
        aria-label="Choose runtime"
        onClose={() => ref.current?.querySelector("form")?.reset()}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          <div className="titlebar">
            <h2>Runtime for {app}</h2>
            <button
              type="button"
              aria-label="Close"
              onClick={() => ref.current?.close()}
            >
              <X size={16} />
            </button>
          </div>
          <Executable path={path} />
          <p>
            This executable will be used on the next approved deployment. The
            running process keeps its current runtime.
          </p>
          <Feedback error={save.error} />
          <button className="primary" disabled={save.isPending}>
            Save runtime
          </button>
        </form>
      </dialog>
    </>
  );
}

type Package = { name: string; version: string; url: string; digest: string };
function Install({ session }: { session: Session }) {
  const [name, select] = useState("java");
  const [version, change] = useState("");
  const inspect = useMutation({
    mutationFn: () =>
      api<Package>(
        "runtimes",
        { action: "inspect", name, version },
        session.csrf,
      ),
  });
  const install = useMutation({
    mutationFn: (digest: string) =>
      api<Runtime>(
        "runtimes",
        { action: "install", name, version, digest },
        session.csrf,
      ),
    onSuccess: async () => {
      inspect.reset();
      await queries.invalidateQueries({ queryKey: ["runtimes"] });
    },
  });
  const busy = install.isPending || inspect.isPending;
  return (
    <details>
      <summary>Install a runtime</summary>
      <form
        onChange={() => {
          inspect.reset();
          install.reset();
        }}
        onSubmit={(e) => {
          e.preventDefault();
          inspect.mutate();
        }}
      >
        <label>
          Distribution
          <select
            disabled={busy}
            value={name}
            onChange={(e) => {
              select(e.target.value);
              change("");
            }}
          >
            <option value="java">Eclipse Temurin JRE</option>
            <option value="node">Node.js runtime</option>
          </select>
        </label>
        <label>
          {name === "java" ? "Java major version" : "Exact Node.js version"}
          <input
            value={version}
            disabled={busy}
            onChange={(e) => change(e.target.value.trim())}
            placeholder={name === "java" ? "21" : "24.11.1"}
            required
          />
        </label>
        <p className="hint">
          Inspection contacts{" "}
          {name === "java"
            ? "Adoptium for the latest JRE in this major version"
            : "nodejs.org for the selected version"}
          . Installation verifies the published checksum and keeps existing
          versions. No application changes automatically.
        </p>
        <button disabled={busy}>
          {inspect.isPending ? "Inspecting…" : "Inspect distribution"}
        </button>
        {inspect.data && (
          <div className="release">
            <strong>{inspect.data.version}</strong>
            <code>{inspect.data.url}</code>
            <code>SHA-256 {inspect.data.digest}</code>
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => install.mutate(inspect.data.digest)}
            >
              {install.isPending ? "Installing…" : "Approve and install"}
            </button>
          </div>
        )}
        {install.isSuccess && (
          <p role="status">Installed {title(install.data)}</p>
        )}
        <Feedback error={inspect.error ?? install.error} />
      </form>
    </details>
  );
}
