import { KeyField, BaseURL } from "./FormFields";
import {
  Deployment,
  LiveReleases,
  type AppsSnapshot,
  type Approval,
  type Compatibility,
} from "./Deployment";
import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, X } from "lucide-react";
import { api, queries, type Session, type Environment } from "./api";
import { ModalDialog } from "./ModalDialog";
import {
  Feedback,
  QueryState,
  RowActionButton,
  StatusRegion,
  TargetNodeBadge,
} from "./shared";

type Source = {
  name: string;
  url: string;
  preferred: boolean;
  repository?: string;
};
type Catalog = { repository: string; channels: string[] };
type Release = {
  kind: string;
  compatibility?: Compatibility;
  component: string;
  variant: string;
  version: string;
  os: string;
  arch: string;
  sha256: string;
  size: number;
  source: { ref?: string; commit?: string };
};
type Index = { channel: string; sequence: number; artifacts: Release[] };

function Connect({
  session,
  path,
  source,
  onReplace,
}: {
  session: Session;
  path: string;
  source?: Source;
  onReplace?: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [direct, setDirect] = useState(!!source?.repository);
  const [interactive, setInteractive] = useState(false);
  const connect = useMutation({
    gcTime: 0,
    mutationFn: (data: FormData) =>
      api<Catalog[]>(
        path,
        { ...Object.fromEntries(data), preferred: data.has("preferred") },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      onReplace?.();
      await queries.cancelQueries({ queryKey: ["catalog", path] });
      queries.removeQueries({ queryKey: ["catalog", path] });
      await queries.invalidateQueries({ queryKey: ["sources", path] });
    },
  });
  const [openKey, setOpenKey] = useState(0);
  return (
    <>
      {source ? (
        <RowActionButton
          context={source.name}
          onClick={() => {
            setDirect(!!source.repository);
            setInteractive(false);
            connect.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Replace credential
        </RowActionButton>
      ) : (
        <button
          className="primary"
          onClick={() => {
            setDirect(false);
            setInteractive(false);
            connect.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Add release source
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        preventCancel={connect.isPending}
        onClose={() => {
          dialog.current?.querySelector("form")?.reset();
          if (!connect.isPending) connect.reset();
        }}
      >
        {({ titleId }) => (
          <form
            key={openKey}
            onSubmit={(e) => {
              e.preventDefault();
              connect.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>
                  {source
                    ? "Replace credential for " + source.name
                    : "Add release source"}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={connect.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  <X size={18} />
                </button>
              </div>
              <TargetNodeBadge />
            </div>
            <label>
              Source type
              <select
                value={direct ? "direct" : "keeper"}
                disabled={!!source}
                onChange={(e) => {
                  setDirect(e.target.value === "direct");
                  setInteractive(false);
                }}
              >
                <option value="keeper">Artifact Keeper</option>
                <option value="direct">Direct HTTPS catalog</option>
              </select>
            </label>
            <label>
              Source key
              <KeyField
                name="name"
                readOnly={!!source}
                defaultValue={source?.name}
                placeholder="builds"
              />
            </label>
            <label>
              Base URL
              <BaseURL
                name="url"
                readOnly={!!source}
                defaultValue={source?.url}
                placeholder={
                  direct
                    ? "https://releases.example.test/catalog"
                    : "https://artifacts.example.test"
                }
              />
            </label>
            {direct && (
              <label>
                Repository key
                <input
                  required
                  name="repository"
                  maxLength={128}
                  pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*"
                  title="Use a repository key starting with a letter or digit."
                  defaultValue={source?.repository}
                  readOnly={!!source}
                />
              </label>
            )}
            <label className="toggle">
              <input
                type="checkbox"
                name="preferred"
                defaultChecked={source?.preferred}
                disabled={source?.preferred}
              />
              Use as default source
            </label>
            <p className="hint">
              {direct
                ? "Enter the catalog root, its repository key and a read-only token."
                : "Enter the Artifact Keeper server address. Use a read token or sign in with an account allowed to browse releases."}
            </p>
            <label>
              Credential
              <select
                disabled={direct}
                value={interactive ? "login" : "token"}
                onChange={(e) => setInteractive(e.target.value === "login")}
              >
                <option value="token">Read token</option>
                <option value="login">Username and password</option>
              </select>
            </label>
            {interactive ? (
              <>
                <label>
                  Username
                  <input name="username" required autoComplete="off" />
                </label>
                <label>
                  Password
                  <input
                    name="password"
                    type="password"
                    required
                    autoComplete="off"
                  />
                </label>
              </>
            ) : (
              <label>
                Read token
                <input
                  required
                  name="token"
                  type="password"
                  autoComplete="off"
                />
              </label>
            )}
            <p className="hint">
              Only the token is stored, encrypted. Replace it here when access
              expires.
            </p>
            <Feedback error={connect.error} />
            <button className="primary" disabled={connect.isPending}>
              {connect.isPending ? "Checking access…" : "Test and save"}
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}

function Browser({
  path,
  name,
  session,
  env,
}: {
  path: string;
  name: string;
  session: Session;
  env: Environment;
}) {
  const [selection, choose] = useState("");
  const url = path + "/" + name;
  const catalog = useQuery({
    queryKey: ["catalog", path, name],
    queryFn: () => api<Catalog[]>(url),
    gcTime: 0,
  });
  const selected =
    !!selection &&
    !!catalog.data?.some((c) =>
      c.channels.some((ch) => c.repository + "/" + ch === selection),
    );
  const release = useQuery({
    queryKey: ["catalog", path, name, selection],
    enabled: selected && !catalog.error && !catalog.isFetching,
    queryFn: () => api<Index>(url + "/" + selection),
    gcTime: 0,
  });
  const apps = useQuery({
    queryKey: ["apps", env.key, session.username],
    queryFn: () => api<AppsSnapshot>("environments/" + env.key + "/apps"),
    enabled: false,
  });
  const releaseSummary =
    selected && !release.isFetching && !release.error && release.data
      ? release.data.artifacts.length === 0
        ? `${selection}: This channel is empty.`
        : `${selection}: ${release.data.artifacts.length} ${release.data.artifacts.length === 1 ? "artifact" : "artifacts"} loaded.`
      : "";
  return (
    <section>
      <StatusRegion visuallyHidden>{releaseSummary}</StatusRegion>
      <button
        onClick={() => {
          choose("");
          void catalog.refetch();
        }}
        disabled={catalog.isFetching}
      >
        Refresh access
      </button>
      <QueryState
        isPending={catalog.isPending}
        isFetching={catalog.isFetching}
        error={catalog.error}
        data={catalog.data}
        dataUpdatedAt={catalog.dataUpdatedAt}
        refetch={catalog.refetch}
        loadingLabel="Checking repositories…"
        empty={<p>No readable release catalogs found.</p>}
      >
        {(catalogs) => (
          <>
            {catalogs.map((c) => (
              <div
                key={c.repository}
                className="flex items-center flex-wrap gap-2"
              >
                <strong>{c.repository}</strong>
                {c.channels.map((ch) => (
                  <button
                    key={ch}
                    aria-pressed={selection === c.repository + "/" + ch}
                    onClick={() => choose(c.repository + "/" + ch)}
                  >
                    {ch}
                  </button>
                ))}
              </div>
            ))}
            {selected && (
              <QueryState
                isPending={release.isPending}
                isFetching={release.isFetching}
                error={release.error}
                data={release.data}
                dataUpdatedAt={release.dataUpdatedAt}
                refetch={release.refetch}
                loadingLabel="Checking releases…"
              >
                {(index) => (
                  <>
                    <h3>
                      {selection} · sequence {index.sequence}
                    </h3>
                    {index.artifacts.length === 0 && (
                      <p>This channel is empty.</p>
                    )}
                    {index.artifacts.map((item, i) => (
                      <div key={i} className="release">
                        <strong>
                          {item.component} {item.variant} · {item.version}
                        </strong>
                        <span>
                          {item.os} / {item.arch} · {item.size.toLocaleString()}{" "}
                          bytes
                        </span>
                        {item.source?.ref && <span>{item.source.ref}</span>}
                        <details>
                          <summary>Verification details</summary>
                          <code>
                            {item.source?.commit || "Commit unavailable"}
                          </code>
                          <code>SHA-256 {item.sha256}</code>
                        </details>
                        {item.compatibility?.api && (
                          <span>API · {item.compatibility.api}</span>
                        )}
                        {session.global &&
                        (!env.stableOnly || index.channel === "stable") &&
                        ((item.kind === "static" &&
                          item.compatibility?.standalone) ||
                          item.kind === "process") &&
                        item.source?.commit ? (
                          (() => {
                            const artifactRelease: Approval = {
                              source: name,
                              repository: selection.split("/")[0]!,
                              channel: index.channel,
                              component: item.component,
                              variant: item.variant,
                              version: item.version,
                              sha256: item.sha256,
                              commit: item.source.commit,
                            };
                            return (
                              <>
                                <Deployment
                                  context={[
                                    item.component,
                                    item.variant,
                                    item.version,
                                    item.os,
                                    item.arch,
                                  ]
                                    .filter(Boolean)
                                    .join(" · ")}
                                  kind={item.kind}
                                  compatibility={item.compatibility}
                                  available={catalogs
                                    .filter(
                                      (c) =>
                                        c.repository !==
                                          selection.split("/")[0] &&
                                        c.channels.includes(index.channel),
                                    )
                                    .map((c) => c.repository)}
                                  env={env}
                                  session={session}
                                  release={artifactRelease}
                                />
                                <LiveReleases
                                  env={env}
                                  release={artifactRelease}
                                  snapshot={apps.error ? undefined : apps.data}
                                />
                              </>
                            );
                          })()
                        ) : (
                          <small>Inspection only</small>
                        )}
                      </div>
                    ))}
                  </>
                )}
              </QueryState>
            )}
          </>
        )}
      </QueryState>
    </section>
  );
}

export function Sources({
  session,
  env,
  back,
}: {
  session: Session;
  env: Environment;
  back: () => void;
}) {
  const path = "environments/" + env.key + "/sources";
  const [open, show] = useState("");
  const list = useQuery({
    queryKey: ["sources", path],
    queryFn: () => api<Source[]>(path),
  });
  return (
    <>
      <button className="back" onClick={back}>
        <ArrowLeft size={16} />
        Applications
      </button>
      <div className="titlebar">
        <h1>Release sources</h1>
        <Connect path={path} session={session} />
      </div>
      <p>
        Browse releases for {env.name}. Selecting a channel does not install
        anything.
      </p>
      <QueryState
        isPending={list.isPending}
        isFetching={list.isFetching}
        error={list.error}
        data={list.data}
        dataUpdatedAt={list.dataUpdatedAt}
        refetch={list.refetch}
        loadingLabel="Loading release sources…"
        empty={
          <div className="empty">
            <h2>No sources connected</h2>
            <p>Use a read credential to discover available releases.</p>
          </div>
        }
      >
        {(sources) =>
          sources.map((src) => {
            const panelId = "source-catalog-" + src.name;
            const expanded = open === src.name;
            return (
              <section className="site" key={src.name}>
                <div className="titlebar">
                  <h2>{src.name}</h2>
                  {src.preferred && <small>Default</small>}
                  <Connect
                    path={path}
                    onReplace={() => show("")}
                    source={src}
                    session={session}
                  />
                </div>
                <code>{src.url}</code>
                <div>
                  <RowActionButton
                    context={src.name}
                    aria-expanded={expanded}
                    aria-controls={panelId}
                    onClick={() => show(expanded ? "" : src.name)}
                  >
                    {expanded ? "Close catalogs" : "Browse releases"}
                  </RowActionButton>
                </div>
                <div id={panelId} hidden={!expanded}>
                  {expanded && (
                    <Browser
                      path={path}
                      name={src.name}
                      session={session}
                      env={env}
                    />
                  )}
                </div>
              </section>
            );
          })
        }
      </QueryState>
    </>
  );
}
