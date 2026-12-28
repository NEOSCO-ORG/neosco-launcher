import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Session } from "./api";
import { ModalDialog } from "./ModalDialog";
import {
  Feedback,
  QueryState,
  RowActionButton,
  TargetNodeBadge,
} from "./shared";

type Distribution = "java" | "node" | "corretto";
type Runtime = {
  name: "java" | "node";
  version?: string;
  path: string;
  provider?: "java" | "corretto";
};
const distributions = {
  java: "Eclipse Temurin JRE",
  corretto: "Amazon Corretto JDK",
  node: "Node.js runtime",
} as const;
const javaLTS = ["17", "21", "25"];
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
  const [executable, setExecutable] = useState(path ?? "");
  const inventory = useInventory();
  return (
    <>
      <QueryState
        isPending={inventory.isPending}
        isFetching={inventory.isFetching}
        error={inventory.error}
        data={inventory.data}
        dataUpdatedAt={inventory.dataUpdatedAt}
        refetch={inventory.refetch}
        loadingLabel="Scanning installed runtimes…"
      >
        {(data) =>
          data.length > 0 ? (
            <label>
              Installed runtime
              <select
                value={
                  data.some((item) => item.path === executable)
                    ? executable
                    : ""
                }
                onChange={(e) => setExecutable(e.target.value)}
              >
                <option value="">Choose an executable to fill the path</option>
                {data.map((item) => (
                  <option key={item.path} value={item.path}>
                    {title(item)} · {item.path}
                  </option>
                ))}
              </select>
            </label>
          ) : null
        }
      </QueryState>
      <label>
        Executable
        <input
          onChange={(e) => setExecutable(e.target.value)}
          required
          name="path"
          value={executable}
          placeholder="Absolute path to a trusted executable"
        />
      </label>
    </>
  );
}
export function RuntimeList({ session }: { session: Session }) {
  const inventory = useInventory();
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="runtimes" tabIndex={-1}>
          Installed runtimes
        </h2>
        <button
          disabled={inventory.isFetching}
          onClick={() => void inventory.refetch()}
        >
          Rescan
        </button>
      </div>
      <p>
        Check for a newer release in the same major version. Installs keep your
        existing files and running applications unchanged.
      </p>
      <Install session={session} inventory={inventory.data ?? []} />
      <QueryState
        isPending={inventory.isPending}
        isFetching={inventory.isFetching}
        error={inventory.error}
        data={inventory.data}
        dataUpdatedAt={inventory.dataUpdatedAt}
        refetch={inventory.refetch}
        loadingLabel="Scanning installed runtimes…"
        empty={
          <span>
            No Java or Node.js installations found. You can still enter a custom
            executable.
          </span>
        }
      >
        {(data) =>
          data.map((item) => (
            <InventoryItem
              key={JSON.stringify(item)}
              item={item}
              inventory={data}
              session={session}
            />
          ))
        }
      </QueryState>
    </section>
  );
}
export function RuntimeEditor({
  session,
  environment,
  app,
  context,
  path,
}: {
  session: Session;
  environment: string;
  app: string;
  context?: string;
  path: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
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
      <RowActionButton
        context={context ?? app}
        onClick={() => {
          save.reset();
          setOpen(true);
          ref.current?.showModal();
        }}
      >
        Runtime
      </RowActionButton>
      <ModalDialog
        dialogRef={ref}
        described
        preventCancel={save.isPending}
        onClose={() => setOpen(false)}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <form
              key={path}
              onSubmit={(e) => {
                e.preventDefault();
                save.mutate(new FormData(e.currentTarget));
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>Runtime for {app}</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={save.isPending}
                    onClick={() => ref.current?.close()}
                  >
                    <X size={16} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              <Executable path={path} />
              <p id={descriptionId}>
                This executable will be used on the next approved deployment.
                The running process keeps its current runtime.
              </p>
              <Feedback error={save.error} />
              <button className="primary" disabled={save.isPending}>
                Save runtime
              </button>
            </form>
          )
        }
      </ModalDialog>
    </>
  );
}

type Package = { name: string; version: string; url: string; digest: string };

type InstallProps = { session: Session; inventory: Runtime[] };
type Selection = { name: Distribution; version: string };

// Compare release numbers numerically, including a fourth Java security
// component. Missing local build metadata must not trigger a reinstall.
function release(version?: string) {
  if (!version) return null;
  const legacy = /^1\.8\.0_(\d+)(?:-b\d+)?$/.exec(version);
  if (legacy) return [8, 0, Number(legacy[1])];
  const parts = /^(\d{1,3}(?:\.\d{1,6}){0,5})(?:\+\d+)?(?:-LTS)?$/.exec(
    version,
  );
  return parts ? parts[1]!.split(".").map(Number) : null;
}

function compare(a: number[], b: number[]) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const delta = (a[i] ?? 0) - (b[i] ?? 0);
    if (delta) return delta;
  }
  return 0;
}

function useDistribution(session: Session) {
  const inspect = useMutation({
    mutationFn: (selection: Selection) =>
      api<Package>(
        "runtimes",
        { action: "inspect", ...selection },
        session.csrf,
      ),
  });
  const install = useMutation({
    mutationFn: ({ selection, pkg }: { selection: Selection; pkg: Package }) =>
      api<Runtime>(
        "runtimes",
        {
          action: "install",
          name: selection.name,
          version: selection.name === "node" ? pkg.version : selection.version,
          digest: pkg.digest,
        },
        session.csrf,
      ),
    onSuccess: async () => {
      inspect.reset();
      await queries.invalidateQueries({ queryKey: ["runtimes"] });
    },
  });
  function reset() {
    inspect.reset();
    install.reset();
  }
  return {
    inspect,
    install,
    reset,
    busy: inspect.isPending || install.isPending,
  };
}

function InventoryItem({
  session,
  item,
  inventory,
}: InstallProps & { item: Runtime }) {
  const action = useDistribution(session);
  const current = release(item.version);
  const major = String(current?.[0]);
  const [name, select] = useState<Distribution>(item.provider ?? item.name);
  return (
    <div className="release" role="group" aria-label={title(item)}>
      <div className="titlebar">
        <strong>
          Installed · {title(item)}
          {item.provider &&
            (item.provider === "java" ? " · Temurin" : " · Corretto")}
        </strong>
        {current && (
          <div className="actions">
            {item.name === "java" &&
              (javaLTS.includes(major) ? (
                <label>
                  <span>Compare with</span>
                  <select
                    aria-label={"Compare with " + title(item)}
                    value={name}
                    disabled={action.busy}
                    onChange={(e) => {
                      action.reset();
                      select(e.target.value as Distribution);
                    }}
                  >
                    <option value="java">{distributions.java}</option>
                    <option value="corretto">{distributions.corretto}</option>
                  </select>
                </label>
              ) : (
                <small>{distributions[name]}</small>
              ))}
            <RowActionButton
              context={title(item)}
              disabled={action.busy}
              onClick={() => {
                action.install.reset();
                action.inspect.mutate({ name, version: major });
              }}
            >
              {action.inspect.isPending ? "Checking…" : "Check for update"}
            </RowActionButton>
          </div>
        )}
      </div>
      <code>{item.path}</code>
      {!current && (
        <small>
          Cannot identify a stable version from local files. Choose a version
          under Install a runtime.
        </small>
      )}
      <Review action={action} inventory={inventory} current={current} />
    </div>
  );
}

function Review({
  action,
  inventory,
  current,
}: {
  action: ReturnType<typeof useDistribution>;
  inventory: Runtime[];
  current?: number[] | null;
}) {
  const { inspect, install, busy } = action;
  const pkg = inspect.data;
  const selection = inspect.variables;
  if (install.isSuccess)
    return (
      <div role="status">
        <strong>Installed {title(install.data)}</strong>
        <p>
          Choose this path in the application's Runtime or executable settings
          when ready.
        </p>
        <code>{install.data.path}</code>
      </div>
    );
  if (!pkg || !selection) return <Feedback error={inspect.error} />;
  const available = release(pkg.version);
  const label = distributions[selection.name] + " " + pkg.version;
  if (current) {
    if (!available || current[0] !== available[0])
      return (
        <span role="alert">
          Cannot compare the returned version safely. Check the distribution
          before installing manually.
        </span>
      );
    if (compare(available, current) <= 0)
      return (
        <span role="status">
          No newer release found. Latest checked: {label}.
        </span>
      );
  }
  const existing = inventory.find((other) => {
    if (other.name !== pkg.name) return false;
    if (other.path.split(/[\\/]/).includes(pkg.digest)) return true;
    const otherVersion = release(other.version);
    return (
      current &&
      otherVersion &&
      available &&
      compare(available, otherVersion) === 0 &&
      (other.name === "node" || other.provider === selection.name)
    );
  });
  if (existing)
    return (
      <div role="status">
        <strong>{label} is already installed.</strong>
        <p>
          Choose this path in the application's Runtime or executable settings.
        </p>
        <code>{existing.path}</code>
      </div>
    );
  return (
    <div className="release">
      <strong>Candidate · {label}</strong>
      <code>{pkg.url}</code>
      <code>SHA-256 {pkg.digest}</code>
      <p className="hint">
        Installs a separate copy. Applications keep their current runtime until
        you change their settings.
      </p>
      <Feedback error={install.error} />
      <button
        type="button"
        className="primary"
        disabled={busy}
        onClick={() => install.mutate({ pkg, selection })}
      >
        {install.isPending ? "Installing…" : "Approve and install"}
      </button>
    </div>
  );
}

function Install({ session, inventory }: InstallProps) {
  const [name, select] = useState<Distribution>("java");
  const [version, change] = useState("");
  const action = useDistribution(session);
  return (
    <details>
      <summary>Install a runtime</summary>
      <form
        onChange={action.reset}
        onSubmit={(e) => {
          e.preventDefault();
          action.install.reset();
          action.inspect.mutate({ name, version });
        }}
      >
        <label>
          Distribution
          <select
            disabled={action.busy}
            value={name}
            onChange={(e) => {
              select(e.target.value as Distribution);
              change("");
            }}
          >
            {Object.entries(distributions).map(([key, label]) => (
              <option key={key} value={key}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label>
          {name === "node" ? "Exact Node.js version" : "Java major version"}
          {name === "corretto" ? (
            <select
              required
              value={version}
              disabled={action.busy}
              onChange={(e) => change(e.target.value)}
            >
              <option value="">Choose Java version</option>
              {javaLTS.map((v) => (
                <option value={v} key={v}>
                  {v}
                </option>
              ))}
            </select>
          ) : (
            <input
              required
              value={version}
              disabled={action.busy}
              onChange={(e) => change(e.target.value.trim())}
              placeholder={name === "node" ? "24.11.1" : "21"}
            />
          )}
        </label>
        <p className="hint">
          {name === "corretto"
            ? "Check Amazon for the latest JDK. Windows requires x64."
            : name === "java"
              ? "Check Adoptium for the latest JRE in this major version."
              : "Check nodejs.org for this exact version."}{" "}
          The launcher verifies the published checksum before installing.
        </p>
        <button disabled={action.busy}>
          {action.inspect.isPending ? "Inspecting…" : "Inspect distribution"}
        </button>
        <Review action={action} inventory={inventory} />
      </form>
    </details>
  );
}
