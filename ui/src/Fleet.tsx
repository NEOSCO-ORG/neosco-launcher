import { KeyField } from "./FormFields";
import { NetworkList } from "./NetworkList";
import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { ModalDialog } from "./ModalDialog";
import { navigateRoute } from "./navigation";
import {
  Feedback,
  JumpTo,
  OperationOutcome,
  QueryErrorBanner,
  QueryState,
  RowActionButton,
  TargetNodeBadge,
  useLauncherContext,
} from "./shared";

type Spoke = {
  key: string;
  name: string;
  url: string;
  allowHttp: boolean;
  caPem?: string;
  hasCredential: boolean;
  created: number;
  updated: number;
};
type Link = {
  id: string;
  name: string;
  role: "viewer" | "operator" | "admin";
  ipAllow: string[];
  created: number;
  rotated: number;
  lastUsed: number;
};
type NodeStatus = {
  version: string;
  schema: number;
  health: "ready" | "degraded" | "unavailable";
  environments: number;
  pausedEnvironments: number;
  applications: number;
  running: number;
  unhealthy: number;
  maintenance: number;
  incidents: number;
  checkedAt: number;
};
type SpokeStatus = {
  key: string;
  name: string;
  url: string;
  online: boolean;
  status?: NodeStatus;
  error?: string;
  checkedAt: number;
};
type CheckResult = {
  current?: string;
  version?: string;
  commit?: string;
  notes?: string;
  sha256?: string;
  size?: number;
  available?: boolean;
  checkedAt?: number;
  nextCheck?: number;
  error?: string;
};
type CheckRow = { key: string; name: string; result: CheckResult };
type UpdateResult = {
  key: string;
  name: string;
  status: "updated" | "failed" | "paused";
  version?: string;
  message?: string;
};
type UpdateSummary = {
  version: string;
  results: UpdateResult[];
  updated: number;
  failed: number;
  paused: number;
  complete: boolean;
};
type LinkToken = { link: Link; token: string };

function SpokeEditor({
  session,
  editing,
  onSaved,
}: {
  session: Session;
  editing?: Spoke;
  onSaved: () => Promise<void> | void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [openKey, setOpenKey] = useState(0);
  const save = useMutation({
    mutationFn: (form: FormData) =>
      api(
        "fleet/spokes/configure",
        {
          key: editing?.key ?? String(form.get("key") ?? "").trim(),
          name: String(form.get("name") ?? "").trim(),
          url: String(form.get("url") ?? "").trim(),
          credential: String(form.get("credential") ?? ""),
          allowHttp: form.has("allowHttp"),
          caPem: String(form.get("caPem") ?? ""),
          create: !editing,
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await onSaved();
    },
  });
  return (
    <>
      {editing ? (
        <RowActionButton
          context={editing.name}
          onClick={() => {
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Edit
        </RowActionButton>
      ) : (
        <button
          className="primary"
          type="button"
          onClick={() => {
            save.reset();
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Add linked launcher
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        preventCancel={save.isPending}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        {({ titleId }) => (
          <form
            key={openKey}
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>
                  {editing ? editing.name : "Add linked launcher"}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={save.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  ×
                </button>
              </div>
              <TargetNodeBadge scope="local" />
            </div>
            <label>
              Launcher key
              <KeyField
                name="key"
                disabled={Boolean(editing)}
                defaultValue={editing?.key}
                placeholder="spoke-one"
              />
            </label>
            <label>
              Display name
              <input
                name="name"
                required
                maxLength={80}
                defaultValue={editing?.name}
                placeholder="Remote launcher"
              />
            </label>
            <label>
              Spoke URL
              <input
                name="url"
                type="url"
                required
                maxLength={2048}
                defaultValue={editing?.url}
                placeholder="https://spoke.example.test:9443"
              />
            </label>
            <label>
              Link credential
              <input
                name="credential"
                type="password"
                autoComplete="off"
                required={!editing}
                placeholder={
                  editing
                    ? "Leave empty to keep the stored credential"
                    : "Paste the one-time credential from the spoke"
                }
              />
            </label>
            <p className="hint">
              The credential is encrypted at rest and never shown again after
              saving. HTTPS is required unless the explicit HTTP exception below
              is checked for this linked launcher.
            </p>
            <label className="toggle">
              <input
                type="checkbox"
                name="allowHttp"
                defaultChecked={editing?.allowHttp}
              />
              Allow plain HTTP for this linked launcher
            </label>
            <label>
              Custom CA certificates (PEM, optional)
              <textarea
                name="caPem"
                rows={4}
                defaultValue={editing?.caPem}
                placeholder="-----BEGIN CERTIFICATE-----"
              />
            </label>
            <Feedback error={save.error} />
            <button className="primary" disabled={save.isPending}>
              Save linked launcher
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}

function LinkEditor({ session }: { session: Session }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [created, setCreated] = useState<LinkToken>();
  const [role, chooseRole] = useState("viewer");
  const [addresses, setAddresses] = useState("");
  const unrestricted =
    role === "admin" && !addresses.split(/[\n,]+/).some((v) => v.trim());
  const create = useMutation({
    mutationFn: (form: FormData) =>
      api<LinkToken>(
        "fleet/links",
        {
          name: String(form.get("name") ?? "").trim(),
          role: String(form.get("role") ?? "viewer"),
          ipAllow: String(form.get("ipAllow") ?? "")
            .split(/[\n,]+/)
            .map((item) => item.trim())
            .filter(Boolean),
        },
        session.csrf,
      ),
    onSuccess: async (result) => {
      dialog.current?.close();
      setCreated(result);
      await queries.invalidateQueries({ queryKey: ["fleet-links"] });
    },
  });
  return (
    <>
      <button
        className="primary"
        type="button"
        onClick={() => {
          create.reset();
          chooseRole("viewer");
          setAddresses("");
          dialog.current?.showModal();
        }}
      >
        New link credential
      </button>
      <ModalDialog
        dialogRef={dialog}
        described
        preventCancel={create.isPending}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        {({ titleId, descriptionId }) => (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              create.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>New link credential</h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={create.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  ×
                </button>
              </div>
              <TargetNodeBadge scope="local" />
            </div>
            <label>
              Credential name
              <input
                name="name"
                required
                maxLength={60}
                placeholder="Hub one"
              />
            </label>
            <label>
              Maximum relay role
              <select
                name="role"
                value={role}
                onChange={(e) => chooseRole(e.target.value)}
              >
                <option value="admin">Administrator</option>
                <option value="operator">Operator</option>
                <option value="viewer">Viewer</option>
              </select>
            </label>
            <label>
              Allowed hub addresses (optional, one per line)
              <NetworkList
                separateCommas
                name="ipAllow"
                value={addresses}
                onChange={(e) => setAddresses(e.target.value)}
                rows={3}
                placeholder="192.0.2.10&#10;198.51.100.0/24"
              />
            </label>
            <p className="hint" id={descriptionId}>
              An empty allowlist permits any address that has the credential.
              The token is shown once and can be rotated or revoked later.
            </p>
            {unrestricted && (
              <label className="toggle">
                <input required type="checkbox" />
                Allow administration from any address with this credential
              </label>
            )}
            <Feedback error={create.error} />
            <button className="primary" disabled={create.isPending}>
              Create credential
            </button>
          </form>
        )}
      </ModalDialog>
      {created && (
        <div className="release" role="status">
          <strong>Link credential · {created.link.name}</strong>
          <span>
            Copy this credential now. It will not be shown again after
            dismissing this message.
          </span>
          <code className="fleet-token">{created.token}</code>
          <button type="button" onClick={() => setCreated(undefined)}>
            I saved this credential
          </button>
        </div>
      )}
    </>
  );
}

function checkedVersions(rows: CheckRow[]) {
  return new Set(
    rows.flatMap(({ result }) =>
      result.available &&
      !result.error &&
      result.version &&
      /^[a-f0-9]{64}$/.test(result.sha256 ?? "")
        ? [result.version]
        : [],
    ),
  );
}

function BulkUpdates({
  session,
  spokes,
}: {
  session: Session;
  spokes: Spoke[];
}) {
  const [reviewOpen, setReviewOpen] = useState(false);
  const [selected, setSelected] = useState(() =>
    spokes.map((spoke) => spoke.key),
  );
  const [version, setVersion] = useState("");
  const check = useMutation({
    mutationFn: () =>
      api<CheckRow[]>("fleet/updates/check", { keys: selected }, session.csrf),
    onSuccess: (rows) => {
      const versions = [...checkedVersions(rows)];
      setVersion(versions.length === 1 ? versions[0]! : "");
    },
  });
  const versions = checkedVersions(check.data ?? []);
  const reviewed = selected.flatMap((key) => {
    const row = check.data?.find((item) => item.key === key);
    const result = row?.result;
    if (
      !row ||
      !result?.available ||
      result.error ||
      result.version !== version ||
      !result.sha256 ||
      !/^[a-f0-9]{64}$/.test(result.sha256)
    )
      return [];
    return [{ key, name: row.name, sha256: result.sha256 }];
  });
  const canReview =
    !check.isPending &&
    !!version &&
    selected.length > 0 &&
    reviewed.length === selected.length;
  const apply = useMutation({
    mutationFn: () =>
      api<UpdateSummary>(
        "fleet/updates/apply",
        {
          keys: selected,
          version,
          sha256ByKey: Object.fromEntries(
            reviewed.map(({ key, sha256 }) => [key, sha256]),
          ),
          confirm: true,
        },
        session.csrf,
      ),
    onSuccess: async () => {
      setReviewOpen(false);
      check.reset();
      setVersion("");
      await queries.invalidateQueries({ queryKey: ["fleet-overview"] });
    },
  });
  const toggle = (key: string, checked: boolean) =>
    setSelected((current) =>
      checked
        ? Array.from(new Set([...current, key]))
        : current.filter((item) => item !== key),
    );
  return (
    <section className="site">
      <div className="titlebar">
        <h2 id="bulk-update" tabIndex={-1}>
          Bulk launcher updates
        </h2>
        <strong>{selected.length} selected</strong>
      </div>
      <p>
        Check signed launcher update metadata on selected linked launchers and
        apply one explicit version sequentially. Every spoke verifies the
        artifact and rolls back independently; a failure pauses remaining
        targets. This never bulk-deploys applications.
      </p>
      {spokes.length === 0 ? (
        <p>Add a linked launcher to enable fleet updates.</p>
      ) : (
        <>
          <fieldset
            className="fleet-targets"
            disabled={apply.isPending || check.isPending}
          >
            <legend>Targets</legend>
            {spokes.map((spoke) => (
              <label className="toggle" key={spoke.key}>
                <input
                  type="checkbox"
                  checked={selected.includes(spoke.key)}
                  onChange={(e) => toggle(spoke.key, e.target.checked)}
                />
                {spoke.name} ({spoke.key})
              </label>
            ))}
          </fieldset>
          <div className="actions">
            <button
              type="button"
              disabled={
                apply.isPending || check.isPending || selected.length === 0
              }
              onClick={() => check.mutate()}
            >
              {check.isPending ? "Checking…" : "Check update metadata"}
            </button>
            <label>
              Target version
              <select
                value={versions.has(version) ? version : ""}
                onChange={(e) => setVersion(e.target.value)}
                disabled={!versions.size || check.isPending || apply.isPending}
              >
                <option value="">
                  {!check.data
                    ? "Check for updates"
                    : versions.size
                      ? "Choose a version"
                      : "No verified updates"}
                </option>
                {[...versions].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="primary"
              disabled={apply.isPending || !canReview}
              onClick={() => {
                apply.reset();
                setReviewOpen(true);
              }}
            >
              Review bulk update
            </button>
          </div>
          {selected.length > 0 && !canReview && !check.isPending && (
            <p className="hint">
              {check.data && version
                ? "Select launchers offering this version. Check again if you added another launcher."
                : "Check for updates, then choose a version offered by every selected launcher."}
            </p>
          )}
          <Feedback error={check.error ?? apply.error} />
          {check.data &&
            (() => {
              const checked = check.data.length;
              const available = check.data.filter(
                (row) => !row.result.error && row.result.available,
              ).length;
              const errors = check.data.filter((row) =>
                Boolean(row.result.error),
              ).length;
              return (
                <OperationOutcome
                  failed={errors > 0}
                  title={`Checked ${checked} ${checked === 1 ? "launcher" : "launchers"} · ${available} ${available === 1 ? "update" : "updates"} available · ${errors} ${errors === 1 ? "error" : "errors"}`}
                  items={check.data.map((row) => ({
                    key: row.key,
                    label: row.name,
                    detail: row.result.error
                      ? row.result.error
                      : row.result.available
                        ? `Version ${row.result.version} available · current ${row.result.current ?? "unknown"}`
                        : "Launcher is up to date",
                    failed: Boolean(row.result.error),
                  }))}
                />
              );
            })()}
          {apply.data && (
            <OperationOutcome
              failed={apply.data.failed > 0}
              title={`Bulk update ${apply.data.complete ? "complete" : "paused"} · updated ${apply.data.updated}, failed ${apply.data.failed}, paused ${apply.data.paused}`}
              items={apply.data.results.map((row) => ({
                key: row.key,
                label: row.name,
                detail: `${row.status}${row.message ? " · " + row.message : ""}`,
                failed: row.status === "failed",
              }))}
            />
          )}
          <ConfirmDialog
            open={reviewOpen}
            ariaLabel="Bulk launcher update"
            title={`Apply launcher ${version}`}
            message={`Apply launcher version ${version} to ${selected.length} linked launcher${selected.length === 1 ? "" : "s"} one at a time. Each target downloads, verifies and self-checks independently, then restarts through its own host service if configured. Remaining targets pause after a failure.`}
            checkboxLabel="I confirm the explicit bulk launcher update"
            isPending={apply.isPending}
            error={apply.error}
            confirmLabel="Confirm bulk update"
            pendingLabel="Updating…"
            confirmAriaLabel="Confirm bulk update"
            submitDisabled={!canReview}
            scope="local"
            danger
            onClose={() => setReviewOpen(false)}
            onConfirm={() => {
              if (canReview && !apply.isPending) apply.mutate();
            }}
          >
            {reviewed.map(({ key, name, sha256 }) => (
              <p key={key}>
                {name} ({key}) · SHA-256{" "}
                <code className="digest">{sha256}</code>
              </p>
            ))}
          </ConfirmDialog>
        </>
      )}
    </section>
  );
}

export function Fleet({ session }: { session: Session }) {
  const launcher = useLauncherContext();
  const spokes = useQuery({
    queryKey: ["fleet-spokes"],
    queryFn: () => api<Spoke[]>("fleet/spokes"),
  });
  const links = useQuery({
    queryKey: ["fleet-links"],
    queryFn: () => api<Link[]>("fleet/links"),
  });
  const overview = useQuery({
    queryKey: ["fleet-overview"],
    queryFn: () => api<SpokeStatus[]>("fleet/overview"),
    enabled: Boolean(spokes.data?.length),
    refetchInterval: 15000,
  });
  const [token, setToken] = useState<{ name: string; token: string }>();
  const [confirming, setConfirming] = useState<
    | { kind: "remove-spoke"; spoke: Spoke }
    | { kind: "rotate-link"; link: Link }
    | { kind: "revoke-link"; link: Link }
    | null
  >(null);
  const rotate = useMutation({
    mutationFn: (link: Link) =>
      api<LinkToken>("fleet/links/rotate", { id: link.id }, session.csrf),
    onSuccess: async (result) => {
      setToken({ name: result.link.name, token: result.token });
      await queries.invalidateQueries({ queryKey: ["fleet-links"] });
    },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api("fleet/links/revoke", { id }, session.csrf),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["fleet-links"] });
    },
  });
  const remove = useMutation({
    mutationFn: (key: string) =>
      api("fleet/spokes/remove", { key }, session.csrf),
    onSuccess: async (_data, key) => {
      if (key === launcher.key) {
        navigateRoute({
          launcher: "",
          environment: "",
          application: "",
          view: "",
          scopeEnv: "",
          scopeApp: "",
        });
      }
      await Promise.all([
        queries.invalidateQueries({ queryKey: ["fleet-spokes"] }),
        queries.invalidateQueries({ queryKey: ["fleet-overview"] }),
      ]);
    },
  });
  const spokeList = spokes.data ?? [];
  const linkList = links.data ?? [];
  const roleReady = spokes.data !== undefined && links.data !== undefined;
  const role = !roleReady
    ? ""
    : spokeList.length && linkList.length
      ? "Hub and spoke"
      : spokeList.length
        ? "Hub"
        : linkList.length
          ? "Spoke"
          : "Standalone";
  const statusByKey = new Map(
    (overview.data ?? []).map((status) => [status.key, status]),
  );
  return (
    <>
      <div className="titlebar">
        <h1>Fleet and linked launchers</h1>
        <strong>{role}</strong>
      </div>
      {launcher.isRemote && (
        <div className="hub-only-banner" role="note">
          <strong>Local hub scope</strong>
          <span>
            Fleet settings always manage the <strong>local hub</strong>, not{" "}
            <strong>{launcher.label}</strong>. Adding or removing linked
            launchers, rotating or revoking inbound credentials, and running
            bulk updates affect the local hub.
          </span>
        </div>
      )}
      <p>
        Link launchers explicitly with a one-time credential and optional IP
        allowlist. Relayed management API calls and streams are proxied
        server-side; credentials never reach browsers and relay actions are
        audited on the spoke with the hub address.
      </p>
      <Feedback error={remove.error ?? rotate.error ?? revoke.error} />
      <JumpTo
        sections={{
          links: "Linked launchers",
          credentials: "Inbound credentials",
          "bulk-update": "Bulk updates",
        }}
      />
      <section className="site">
        <div className="titlebar">
          <h2 id="links" tabIndex={-1}>
            Linked launchers
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={overview.isFetching || !spokeList.length}
              onClick={() => void overview.refetch()}
            >
              {overview.isFetching ? "Refreshing…" : "Refresh status"}
            </button>
            <SpokeEditor
              session={session}
              onSaved={async () => {
                await Promise.all([
                  queries.invalidateQueries({ queryKey: ["fleet-spokes"] }),
                  queries.invalidateQueries({ queryKey: ["fleet-overview"] }),
                ]);
              }}
            />
          </div>
        </div>
        <p>
          Hub connections to spokes. HTTPS is required by default; plain HTTP
          requires an explicit scoped exception. Custom CA certificates can
          verify private certificate authorities.
        </p>
        {spokeList.length > 0 && overview.error && (
          <QueryErrorBanner
            error={overview.error}
            stale={overview.data !== undefined}
            dataUpdatedAt={overview.dataUpdatedAt}
            isFetching={overview.isFetching}
            refetch={overview.refetch}
          />
        )}
        <QueryState
          isPending={spokes.isPending}
          isFetching={spokes.isFetching}
          error={spokes.error}
          data={spokes.data}
          dataUpdatedAt={spokes.dataUpdatedAt}
          refetch={spokes.refetch}
          loadingLabel="Loading linked launchers…"
          empty={<p>No linked launchers configured.</p>}
        >
          {(items) => (
            <div className="rows">
              {items.map((spoke) => {
                const status = statusByKey.get(spoke.key);
                const overviewLoading =
                  !status && (overview.isPending || overview.isFetching);
                const overviewError =
                  !status && !overviewLoading && overview.isError;
                const statusStale = Boolean(status) && overview.isError;
                const baseSeverity = status
                  ? status.online && status.status
                    ? status.status.health === "unavailable"
                      ? "error"
                      : status.status.unhealthy > 0 ||
                          status.status.incidents > 0 ||
                          status.status.health !== "ready"
                        ? "warning"
                        : "healthy"
                    : "error"
                  : overviewError
                    ? "error"
                    : "";
                const severity =
                  statusStale && baseSeverity === "healthy"
                    ? "warning"
                    : baseSeverity;
                const statusSummary = status
                  ? status.online && status.status
                    ? `Online · version ${status.status.version} · ${status.status.health} · ${status.status.applications} apps (${status.status.running} running, ${status.status.unhealthy} unhealthy) · ${status.status.environments} environments · ${status.status.incidents} open incidents`
                    : `Offline · ${status.error ?? "no response"}`
                  : overviewLoading
                    ? "Checking status…"
                    : overviewError
                      ? "Status unavailable"
                      : "Status not checked yet";
                return (
                  <div className="release" key={spoke.key}>
                    <div className="titlebar">
                      <strong>
                        {spoke.name} · <code>{spoke.key}</code>
                      </strong>
                      <div className="flex flex-wrap gap-2">
                        <SpokeEditor
                          session={session}
                          editing={spoke}
                          onSaved={async () => {
                            await Promise.all([
                              queries.invalidateQueries({
                                queryKey: ["fleet-spokes"],
                              }),
                              queries.invalidateQueries({
                                queryKey: ["fleet-overview"],
                              }),
                            ]);
                          }}
                        />
                        <RowActionButton
                          context={spoke.name}
                          disabled={remove.isPending}
                          onClick={() => {
                            remove.reset();
                            setConfirming({ kind: "remove-spoke", spoke });
                          }}
                        >
                          Remove
                        </RowActionButton>
                      </div>
                    </div>
                    <code>{spoke.url}</code>
                    <span className={severity}>
                      {statusStale ? `Stale · ${statusSummary}` : statusSummary}
                    </span>
                    <small>
                      {spoke.allowHttp
                        ? "Explicit plain-HTTP exception · "
                        : "HTTPS · "}
                      {spoke.hasCredential
                        ? "credential stored encrypted"
                        : "credential missing"}
                      {spoke.caPem ? " · custom CA" : ""}
                    </small>
                  </div>
                );
              })}
            </div>
          )}
        </QueryState>
      </section>
      <section className="site">
        <div className="titlebar">
          <h2 id="credentials" tabIndex={-1}>
            Inbound link credentials
          </h2>
          <LinkEditor session={session} />
        </div>
        <p>
          Spoke credentials accepted by the relay listener. The credential is
          shown once, stored encrypted, and can be rotated or revoked. An empty
          allowlist accepts any address that presents the credential.
        </p>
        {token && (
          <div className="release" role="status">
            <strong>Rotated credential · {token.name}</strong>
            <span>
              Copy this replacement credential now. It will not be shown again.
            </span>
            <code className="fleet-token">{token.token}</code>
            <button type="button" onClick={() => setToken(undefined)}>
              I saved this credential
            </button>
          </div>
        )}
        <QueryState
          isPending={links.isPending}
          isFetching={links.isFetching}
          error={links.error}
          data={links.data}
          dataUpdatedAt={links.dataUpdatedAt}
          refetch={links.refetch}
          loadingLabel="Loading inbound credentials…"
          empty={<p>No inbound link credentials.</p>}
        >
          {(items) => (
            <div className="rows">
              {items.map((link) => (
                <div className="release" key={link.id}>
                  <strong>
                    {link.name} · {link.role}
                  </strong>
                  <span>
                    {link.ipAllow.length
                      ? "Allowed hubs: " + link.ipAllow.join(", ")
                      : "Allowed hubs: any address with this credential"}
                  </span>
                  <small>
                    {link.lastUsed
                      ? "Last used " +
                        new Date(link.lastUsed * 1000).toLocaleString()
                      : "Not used yet"}
                  </small>
                  <div className="actions">
                    <RowActionButton
                      context={link.name}
                      disabled={rotate.isPending}
                      onClick={() => {
                        rotate.reset();
                        setConfirming({ kind: "rotate-link", link });
                      }}
                    >
                      Rotate
                    </RowActionButton>
                    <RowActionButton
                      context={link.name}
                      disabled={revoke.isPending}
                      onClick={() => {
                        revoke.reset();
                        setConfirming({ kind: "revoke-link", link });
                      }}
                    >
                      Revoke
                    </RowActionButton>
                  </div>
                </div>
              ))}
            </div>
          )}
        </QueryState>
      </section>
      <ConfirmDialog
        open={Boolean(confirming)}
        scope="local"
        title={
          confirming?.kind === "remove-spoke"
            ? `Remove ${confirming.spoke.name}`
            : confirming?.kind === "rotate-link"
              ? `Rotate ${confirming.link.name}`
              : confirming?.kind === "revoke-link"
                ? `Revoke ${confirming.link.name}`
                : ""
        }
        ariaLabel={
          confirming?.kind === "remove-spoke"
            ? "Remove linked launcher"
            : confirming?.kind === "rotate-link"
              ? "Rotate link credential"
              : "Revoke link credential"
        }
        message={
          confirming?.kind === "remove-spoke"
            ? `Remove linked launcher ${confirming.spoke.name} (${confirming.spoke.url}) from this hub?`
            : confirming?.kind === "rotate-link"
              ? `Rotate inbound link credential ${confirming.link.name}? The previous token stops working immediately.`
              : confirming?.kind === "revoke-link"
                ? `Revoke inbound link credential ${confirming.link.name}? The hub will lose access immediately.`
                : ""
        }
        hint={
          confirming?.kind === "remove-spoke"
            ? confirming.spoke.key === launcher.key
              ? "The stored relay credential for this spoke will be deleted and the console will return to Local launcher. The remote launcher itself is not affected."
              : "The stored relay credential for this spoke will be deleted. The remote launcher itself is not affected."
            : confirming?.kind === "rotate-link"
              ? "A replacement credential will be shown once after rotation."
              : "This action cannot be undone. Create a new credential if the hub needs access again."
        }
        confirmLabel={
          confirming?.kind === "remove-spoke"
            ? "Remove launcher"
            : confirming?.kind === "rotate-link"
              ? "Rotate credential"
              : "Revoke credential"
        }
        pendingLabel={
          confirming?.kind === "remove-spoke"
            ? "Removing…"
            : confirming?.kind === "rotate-link"
              ? "Rotating…"
              : "Revoking…"
        }
        danger
        isPending={
          confirming?.kind === "remove-spoke"
            ? remove.isPending
            : confirming?.kind === "rotate-link"
              ? rotate.isPending
              : confirming?.kind === "revoke-link"
                ? revoke.isPending
                : false
        }
        error={
          confirming?.kind === "remove-spoke"
            ? remove.error
            : confirming?.kind === "rotate-link"
              ? rotate.error
              : confirming?.kind === "revoke-link"
                ? revoke.error
                : null
        }
        onConfirm={() => {
          if (!confirming) return;
          if (confirming.kind === "remove-spoke") {
            remove.mutate(confirming.spoke.key, {
              onSuccess: () => setConfirming(null),
            });
          } else if (confirming.kind === "rotate-link") {
            rotate.mutate(confirming.link, {
              onSuccess: () => setConfirming(null),
            });
          } else {
            revoke.mutate(confirming.link.id, {
              onSuccess: () => setConfirming(null),
            });
          }
        }}
        onClose={() => {
          const current = confirming;
          setConfirming(null);
          if (current?.kind === "remove-spoke" && !remove.isPending)
            remove.reset();
          else if (current?.kind === "rotate-link" && !rotate.isPending)
            rotate.reset();
          else if (current?.kind === "revoke-link" && !revoke.isPending)
            revoke.reset();
        }}
      />
      <BulkUpdates
        key={JSON.stringify(
          spokeList.map(({ key, url, updated }) => [key, url, updated]),
        )}
        session={session}
        spokes={spokeList}
      />
    </>
  );
}
