import { useRef } from "react";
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
export function RuntimeList() {
  const { data, error, refetch, isFetching } = useInventory();
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Installed runtimes</h2>
        <button disabled={isFetching} onClick={() => void refetch()}>
          Rescan
        </button>
      </div>
      <p>
        Version labels come from local installation metadata. Verify the path
        before selecting a runtime.
      </p>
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
