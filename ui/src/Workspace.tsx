import { KeyField } from "./FormFields";
import { AppDirectory } from "./AppDirectory";
import { ModalDialog } from "./ModalDialog";
import { WorkspaceTools } from "./WorkspaceTools";
import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useState,
  useRef,
  useLayoutEffect,
} from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  ShieldCheck,
  Bell,
  Box,
  Users,
  History,
  Globe,
  Pencil,
  KeyRound,
  Layers3,
  LogOut,
  Monitor,
  Network,
  Plus,
  Server,
  X,
} from "lucide-react";
import {
  api,
  queries,
  refreshSession,
  setRemoteLauncher,
  switchLauncher,
  type Environment,
  type Session,
  type Overview,
} from "./api";
import {
  Brand,
  Breadcrumbs,
  ConfirmDialog,
  ErrorBoundary,
  Feedback,
  JumpTo,
  LauncherProvider,
  Local,
  RowActionButton,
  SkipLink,
  StateView,
  StatusRegion,
  TargetNodeBadge,
  useDocumentTitle,
  type BreadcrumbItem,
} from "./shared";
import {
  formatRouteAnnouncement,
  navigateRoute,
  resolveRouteTitle,
  routeRequiresOverview,
  useLauncherRoute,
} from "./navigation";
import { setLauncherEventsPaused, useLauncherEvents } from "./events";
import { useLauncherRum } from "./rum";

const Applications = lazy(() =>
  import("./Applications").then((m) => ({ default: m.Applications })),
);
const Databases = lazy(() =>
  import("./Databases").then((m) => ({ default: m.Databases })),
);
const Sources = lazy(() =>
  import("./Sources").then((m) => ({ default: m.Sources })),
);
const Metrics = lazy(() =>
  import("./Metrics").then((m) => ({ default: m.Metrics })),
);
const Traffic = lazy(() =>
  import("./Traffic").then((m) => ({ default: m.Traffic })),
);
const Alerts = lazy(() =>
  import("./Alerts").then((m) => ({ default: m.Alerts })),
);
const SharedSecrets = lazy(() =>
  import("./SharedSecrets").then((m) => ({ default: m.SharedSecrets })),
);
const Access = lazy(() =>
  import("./Access").then((m) => ({ default: m.Access })),
);
const Audit = lazy(() =>
  import("./Access").then((m) => ({ default: m.Audit })),
);
const PublicStatus = lazy(() =>
  import("./Status").then((m) => ({ default: m.PublicStatus })),
);
const Fleet = lazy(() => import("./Fleet").then((m) => ({ default: m.Fleet })));
const Security = lazy(() =>
  import("./Security").then((m) => ({ default: m.Security })),
);
const Transfer = lazy(() =>
  import("./Transfer").then((m) => ({ default: m.Transfer })),
);
const Diagnostics = lazy(() =>
  import("./Diagnostics").then((m) => ({ default: m.Diagnostics })),
);
const LauncherLogs = lazy(() =>
  import("./Diagnostics").then((m) => ({ default: m.LauncherLogs })),
);
const HostService = lazy(() =>
  import("./HostService").then((m) => ({ default: m.HostService })),
);
const Updates = lazy(() =>
  import("./Updates").then((m) => ({ default: m.Updates })),
);
const RuntimeList = lazy(() =>
  import("./Runtimes").then((m) => ({ default: m.RuntimeList })),
);
function NewEnvironment({
  first,
  global,
  csrf,
  env,
}: {
  first?: boolean;
  global: boolean;
  csrf: string;
  env?: Overview["environments"][number];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [stableOnly, restrict] = useState(false);
  const [group, setGroup] = useState("");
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
    mutationFn: () =>
      env
        ? api(
            "environments/" + env.key + "/rename",
            {
              name,
              group: global ? group : undefined,
              stableOnly: global ? stableOnly : undefined,
            },
            csrf,
          )
        : api("environments", { key, name, group, stableOnly }, csrf),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["overview"] });
      dialog.current?.close();
    },
  });
  return (
    <>
      {env ? (
        <RowActionButton
          context={env.name}
          onClick={() => {
            create.reset();
            setName(env.name);
            setGroup(env.group ?? "");
            restrict(env.stableOnly ?? false);
            setCustom(undefined);
            dialog.current?.showModal();
          }}
        >
          <Pencil size={15} />
          {global ? "Settings" : "Rename"}
        </RowActionButton>
      ) : (
        <button
          type="button"
          className="primary"
          onClick={() => {
            create.reset();
            setName("");
            setGroup("");
            restrict(false);
            setCustom(undefined);
            dialog.current?.showModal();
          }}
        >
          <Plus size={17} />
          {first ? "Create your first environment" : "New environment"}
        </button>
      )}
      <ModalDialog dialogRef={dialog} preventCancel={create.isPending}>
        {({ titleId }) => (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              create.mutate();
            }}
          >
            <div className="dialog-header">
              <div className="flex items-center justify-between">
                <h2 id={titleId}>
                  {env ? "Environment settings" : "New environment"}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={create.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  <X size={18} />
                </button>
              </div>
              <TargetNodeBadge />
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
            {global && (
              <label>
                Group (optional)
                <input
                  maxLength={40}
                  list="environment-groups"
                  value={group}
                  onChange={(e) => setGroup(e.target.value)}
                  placeholder="Production"
                />
              </label>
            )}
            {!env && (
              <>
                <label>
                  Environment key
                  <KeyField
                    reserved
                    value={key}
                    onChange={(e) => setCustom(e.target.value)}
                    placeholder="local-testing"
                  />
                </label>
                <p className="hint">
                  The key appears in the URL. The launcher reserves a block of
                  ports for this environment.
                </p>
              </>
            )}
            {global && (
              <>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={stableOnly}
                    onChange={(e) => restrict(e.target.checked)}
                  />
                  Stable releases only
                </label>
                <p className="hint">
                  Applies to new deployments and rollbacks. Existing sites and
                  release browsing stay available.
                </p>
              </>
            )}
            <Feedback error={create.error} />
            <button className="primary" disabled={create.isPending}>
              {env ? "Save changes" : "Create environment"}
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}
function DeleteEnvironment({
  env,
  csrf,
}: {
  env: Overview["environments"][number];
  csrf: string;
}) {
  const [open, setOpen] = useState(false);
  const remove = useMutation({
    mutationFn: (confirm: boolean) =>
      api("environments/" + env.key + "/delete", { confirm }, csrf),
    onSuccess: async () => {
      setOpen(false);
      await queries.invalidateQueries({ queryKey: ["overview"] });
    },
  });
  return (
    <>
      <RowActionButton
        context={env.name}
        className="remove-env"
        onClick={() => {
          remove.reset();
          setOpen(true);
        }}
      >
        Delete environment
      </RowActionButton>
      <ConfirmDialog
        open={open}
        ariaLabel="Delete environment"
        title={`Delete ${env.name}`}
        isPending={remove.isPending}
        error={remove.error}
        checkboxLabel="I understand the environment and its launcher-managed records will be removed"
        confirmLabel="Confirm deletion"
        pendingLabel="Deleting…"
        confirmAriaLabel="Confirm deletion"
        danger
        onClose={() => setOpen(false)}
        onConfirm={() => remove.mutate(true)}
      >
        <p>
          This stops running processes and removes this environment's
          applications, database profiles, stored credentials, routes,
          schedules, backups, launcher-managed release packages, database files,
          logs, shared-secret delegations and scoped roles.
        </p>
        <p className="hint">
          Operator-owned site directories, executables, working and data
          directories, external database data, global shared secrets and audit
          records are retained. The port block and public aliases are released.
          This action cannot be undone.
        </p>
      </ConfirmDialog>
    </>
  );
}
function MoveBlock({
  env,
  blocks,
  blockSize,
  csrf,
}: {
  env: Overview["environments"][number];
  blocks: number[];
  blockSize: number;
  csrf: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const available = blocks.filter(
    (port) =>
      !filter ||
      String(port).startsWith(filter) ||
      (Number(filter) >= port && Number(filter) < port + blockSize),
  );
  const move = useMutation({
    mutationFn: (port: number) =>
      api("environments/" + env.key + "/block", { port }, csrf),
    onSuccess: async () => {
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["overview"] });
    },
  });
  return (
    <>
      <RowActionButton
        context={env.name}
        disabled={blocks.length === 0}
        onClick={() => {
          move.reset();
          setFilter("");
          setOpen(true);
          dialog.current?.showModal();
        }}
      >
        Move block
      </RowActionButton>
      <ModalDialog
        dialogRef={dialog}
        described={open}
        preventCancel={move.isPending}
        onClose={() => setOpen(false)}
      >
        {({ titleId, descriptionId }) =>
          open && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const data = new FormData(e.currentTarget);
                move.mutate(Number(data.get("port")));
              }}
            >
              <div className="dialog-header">
                <div className="titlebar">
                  <h2 id={titleId}>Move {env.name}</h2>
                  <button
                    type="button"
                    aria-label="Close"
                    disabled={move.isPending}
                    onClick={() => dialog.current?.close()}
                  >
                    <X size={16} />
                  </button>
                </div>
                <TargetNodeBadge />
              </div>
              <div id={descriptionId}>
                <p>
                  Current block: {env.port}–{env.port + blockSize - 1}.
                </p>
                <p className="hint">
                  The environment must have no running applications or pending
                  process operations. Moving changes the reserved block only;
                  public aliases and application settings stay the same.
                </p>
              </div>
              <label>
                Filter free blocks by port
                <input
                  type="search"
                  inputMode="numeric"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value.trim())}
                />
              </label>
              {available.length === 0 && (
                <p role="status">No free blocks match this port.</p>
              )}
              <label>
                New port block
                <select name="port" required key={filter}>
                  {available.map((port) => (
                    <option key={port} value={port}>
                      {port}–{port + blockSize - 1}
                      {port === available[0] ? " · Suggested" : ""}
                    </option>
                  ))}
                </select>
              </label>
              <Feedback error={move.error} />
              <button className="primary" disabled={move.isPending}>
                {move.isPending ? "Moving…" : "Move environment"}
              </button>
            </form>
          )
        }
      </ModalDialog>
    </>
  );
}
function RouteCommitSentinel({
  routeKey,
  onCommit,
}: {
  routeKey: string;
  onCommit: (routeKey: string) => void;
}) {
  useEffect(() => {
    onCommit(routeKey);
  }, [routeKey, onCommit]);
  return null;
}

const EMPTY_ENVIRONMENTS: Environment[] = [];

export function Workspace({ session }: { session: Session }) {
  const route = useLauncherRoute();
  const launcherKey = route.launcher;
  const selected = route.environment;
  const [syncedLauncher, setSyncedLauncher] = useState(() => {
    setRemoteLauncher(launcherKey);
    return launcherKey;
  });
  const launcherReady = syncedLauncher === launcherKey;
  const events = useLauncherEvents(syncedLauncher);
  useLauncherRum(session);
  const spokes = useQuery({
    queryKey: ["fleet-spokes"],
    queryFn: () =>
      api<{ key: string; name: string; url: string }[]>("fleet/spokes"),
    enabled: session.global,
  });
  const isRemote = Boolean(launcherKey);
  const linked = spokes.data?.find((spoke) => spoke.key === launcherKey);
  const unresolved = isRemote && !linked;
  const launcherLabel = isRemote
    ? (linked?.name ?? launcherKey)
    : "Local launcher";

  const changeLauncher = (key: string) => {
    navigateRoute({
      launcher: key,
      environment: "",
      view: "",
      scopeEnv: "",
      scopeApp: "",
    });
  };
  const menus = useMemo(
    () => [
      { name: "Environments", icon: Layers3 },
      ...(session.global
        ? [
            { name: "Users", icon: Users },
            { name: "Shared secrets", icon: KeyRound },
            { name: "Audit log", icon: History },
            { name: "Public status", icon: Globe },
            { name: "Fleet", icon: Network },
          ]
        : []),
      ...(session.global ||
      Object.values(session.roles).some(
        (r) => r === "admin" || r === "operator",
      )
        ? [{ name: "Alerts", icon: Bell }]
        : []),
      ...(session.global || Object.keys(session.roles).length > 0
        ? [
            { name: "SecOps", icon: ShieldCheck },
            { name: "Metrics", icon: Activity },
          ]
        : []),
      { name: "Security", icon: KeyRound },
      { name: "Installation", icon: Server },
    ],
    [session.global, session.roles],
  );
  const toolSections = useMemo(() => menus.map((m) => m.name), [menus]);
  const navigateFromTools = useCallback(
    (section: string, key: string, application: string, view = "", sub = "") =>
      navigateRoute({
        section,
        environment: section === "Environments" ? key : "",
        application,
        view,
        sub,
        scopeEnv:
          section === "SecOps" ? route.scopeEnv || route.environment : "",
        scopeApp:
          section === "SecOps" && sub
            ? route.scopeApp || route.application
            : "",
      }),
    [route.scopeEnv, route.scopeApp, route.environment, route.application],
  );
  const groupsOfLinks = [
    ["Workspace", ["Environments", "Shared secrets", "Fleet", "Public status"]],
    ["Monitoring", ["Metrics", "Alerts", "SecOps", "Audit log"]],
    ["Administration", ["Users", "Security", "Installation"]],
  ] as const;
  const tab = menus.some((menu) => menu.name === route.section)
    ? route.section
    : "Environments";
  const select = (key: string) =>
    navigateRoute({
      section: "Environments",
      environment: key,
      view: "",
    });
  const setTab = (name: string) =>
    navigateRoute({
      section: name,
      environment: "",
      view: "",
      sub: "",
      scopeEnv: "",
      scopeApp: "",
    });
  const logout = useMutation({
    mutationFn: () => api("logout", {}, session.csrf),
    onMutate: () => setLauncherEventsPaused(true),
    onError: () => setLauncherEventsPaused(false),
    onSuccess: () => {
      setLauncherEventsPaused(true);
      setRemoteLauncher("");
      setSyncedLauncher("");
      navigateRoute(
        {
          section: "Environments",
          environment: "",
          view: "",
          sub: "",
          scopeEnv: "",
          scopeApp: "",
          launcher: "",
        },
        { replace: true },
      );
      return refreshSession();
    },
  });
  const signingOut = logout.isPending || logout.isSuccess;
  const requiresOverview = routeRequiresOverview(route);
  const { data, error, dataUpdatedAt, errorUpdatedAt, refetch, isFetching } =
    useQuery({
      queryKey: ["overview", session.username, launcherKey],
      queryFn: () => api<Overview>("overview"),
      enabled: launcherReady && requiresOverview && !signingOut,
      refetchInterval:
        launcherReady &&
        requiresOverview &&
        !signingOut &&
        tab === "Environments" &&
        !selected
          ? 15000
          : false,
    });
  useEffect(() => {
    if (syncedLauncher === launcherKey) return;
    let cancelled = false;
    void switchLauncher(launcherKey).then(() => {
      if (!cancelled) setSyncedLauncher(launcherKey);
    });
    return () => {
      cancelled = true;
    };
  }, [launcherKey, syncedLauncher]);
  const offline =
    launcherReady &&
    !(tab === "Fleet" && isRemote) &&
    ((events.status === "offline" && (!isRemote || !navigator.onLine)) ||
      (requiresOverview &&
        error instanceof TypeError &&
        events.status !== "connected"));
  const retryConnection = useCallback(() => {
    events.reconnect();
    void queries.invalidateQueries({ refetchType: "active" });
  }, [events.reconnect]);
  const launcherContext = useMemo(
    () => ({
      isRemote,
      key: launcherKey,
      label: launcherLabel,
      unresolved,
      offline,
      retryConnection,
    }),
    [
      isRemote,
      launcherKey,
      launcherLabel,
      unresolved,
      offline,
      retryConnection,
    ],
  );
  const toolEnvironments = useMemo(
    () => data?.environments ?? EMPTY_ENVIRONMENTS,
    [data?.environments],
  );
  const current = data?.environments.find((e) => e.key === selected);
  const availableBlocks = useMemo(() => {
    const environments = data?.environments;
    const firstPort = data?.firstPort;
    const lastPort = data?.lastPort;
    const blockSize = data?.blockSize;
    if (
      !environments ||
      firstPort === undefined ||
      lastPort === undefined ||
      !blockSize ||
      blockSize <= 0
    ) {
      return [];
    }
    const occupied = new Set(environments.map((item) => item.port));
    const blocks: number[] = [];
    for (
      let port = firstPort + blockSize;
      port + blockSize - 1 <= lastPort;
      port += blockSize
    ) {
      if (!occupied.has(port)) blocks.push(port);
    }
    return blocks;
  }, [data?.environments, data?.firstPort, data?.lastPort, data?.blockSize]);
  const role = session.roles[selected];
  const admin = session.global || role === "admin";
  const invalidScope = route.invalidScope === true;
  const invalidLauncher = route.invalidLauncher === true;
  const editableEnvs =
    data?.environments.filter(
      (env) => session.global || session.roles[env.key] === "admin",
    ) ?? [];
  const openPolicyScope = (environment: string) =>
    navigateRoute({
      section: route.section,
      sub: route.section === "SecOps" ? route.sub || "rules" : "",
      scopeEnv: environment,
      scopeApp: "",
    });
  const unavailable =
    route.unavailable ||
    tab !== route.section ||
    (selected && !current) ||
    (route.view === "sources" && !admin) ||
    (route.view === "databases" && !admin && role !== "operator") ||
    (tab === "SecOps" &&
      ["rules", "waf", "pages", "bans"].includes(route.sub) &&
      !session.global &&
      !(route.scopeEnv
        ? session.roles[route.scopeEnv] === "admin"
        : Object.values(session.roles).includes("admin")));
  const isUnavailable = Boolean(
    route.unavailable || ((!requiresOverview || data) && unavailable),
  );
  const routeKey = [
    syncedLauncher,
    tab,
    selected,
    route.application,
    route.view,
    route.sub,
    isUnavailable ? "unavailable" : "",
  ].join(":");
  const routeTitle = resolveRouteTitle(route, {
    environmentName: current?.name,
    launcherName: linked?.name,
    unavailable: isUnavailable,
    switchingLauncher: !launcherReady,
    connectionError: Boolean(
      launcherReady && requiresOverview && error && !data,
    ),
  });
  useDocumentTitle(routeTitle);
  const routeAnnouncementLabel = formatRouteAnnouncement(routeTitle);
  const mainContentRef = useRef<HTMLElement>(null);
  const committedRouteKeyRef = useRef<string | null>(null);
  const pendingTransitionRef = useRef(false);
  const activeRouteKeyRef = useRef(routeKey);
  const routeAnnouncementLabelRef = useRef(routeAnnouncementLabel);
  const announceTimerRef = useRef<number | null>(null);
  const [routeAnnouncement, setRouteAnnouncement] = useState("");
  useLayoutEffect(() => {
    activeRouteKeyRef.current = routeKey;
    routeAnnouncementLabelRef.current = routeAnnouncementLabel;
  });
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
    if (announceTimerRef.current !== null) {
      window.clearTimeout(announceTimerRef.current);
      announceTimerRef.current = null;
    }
    if (
      committedRouteKeyRef.current !== null &&
      committedRouteKeyRef.current !== routeKey
    ) {
      pendingTransitionRef.current = true;
      setRouteAnnouncement("");
    }
  }, [routeKey]);
  useEffect(() => {
    return () => {
      if (announceTimerRef.current !== null) {
        window.clearTimeout(announceTimerRef.current);
        announceTimerRef.current = null;
      }
    };
  }, []);
  const handleRouteCommit = useCallback((committedKey: string) => {
    if (activeRouteKeyRef.current !== committedKey) return;
    if (committedRouteKeyRef.current === null) {
      committedRouteKeyRef.current = committedKey;
      pendingTransitionRef.current = false;
      return;
    }
    if (
      !pendingTransitionRef.current &&
      committedRouteKeyRef.current === committedKey
    ) {
      return;
    }
    committedRouteKeyRef.current = committedKey;
    pendingTransitionRef.current = false;
    mainContentRef.current?.focus({ preventScroll: true });
    if (announceTimerRef.current !== null) {
      window.clearTimeout(announceTimerRef.current);
    }
    const label = routeAnnouncementLabelRef.current;
    announceTimerRef.current = window.setTimeout(() => {
      announceTimerRef.current = null;
      if (activeRouteKeyRef.current !== committedKey) return;
      setRouteAnnouncement(label);
    }, 30);
  }, []);
  const isNonSuspendingView =
    launcherReady &&
    ((requiresOverview && Boolean(error) && !data) ||
      ((!requiresOverview || Boolean(data)) && unavailable));
  useEffect(() => {
    if (isNonSuspendingView) {
      handleRouteCommit(routeKey);
    }
  }, [isNonSuspendingView, routeKey, handleRouteCommit]);
  const groups = data
    ? Array.from(
        data.environments.reduce((map, env) => {
          const label = env.group?.trim() ?? "";
          map.set(label, [...(map.get(label) ?? []), env]);
          return map;
        }, new Map<string, Overview["environments"]>()),
      ).sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)))
    : [];
  const breadcrumbItems: BreadcrumbItem[] = [
    {
      key: "launcher",
      label:
        tab === "Fleet"
          ? "Local hub"
          : isRemote
            ? "Linked launcher · " + launcherLabel
            : "Local launcher",
      icon: <Monitor size={16} aria-hidden="true" />,
    },
    ...(current
      ? [
          {
            key: "environments",
            label: "Environments",
            ariaLabel: "Environments directory",
            onClick: () => select(""),
          },
          ...(route.application || route.view
            ? [
                {
                  key: "environment",
                  label: current.name,
                  onClick: () => select(current.key),
                },
                {
                  key: "subview",
                  label:
                    route.application ||
                    (route.view === "sources"
                      ? "Release sources"
                      : "Databases"),
                  current: true,
                  emphasis: true,
                },
              ]
            : [
                {
                  key: "environment",
                  label: current.name,
                  current: true,
                  emphasis: true,
                },
              ]),
        ]
      : [
          {
            key: "section",
            label: tab,
            current: true,
          },
        ]),
  ];
  return (
    <LauncherProvider value={launcherContext}>
      <div className="workspace">
        <SkipLink />
        <aside className="side">
          <Brand />
          <nav aria-label="Main menu">
            <select
              className="compact-menu"
              aria-label="Go to section"
              value={current ? "" : tab}
              onChange={(e) => setTab(e.target.value)}
            >
              {current && (
                <option value="" disabled>
                  Go to section…
                </option>
              )}
              {groupsOfLinks.map(([title, names]) => (
                <optgroup key={title} label={title}>
                  {names
                    .filter((name) => menus.some((item) => item.name === name))
                    .map((name) => (
                      <option key={name}>{name}</option>
                    ))}
                </optgroup>
              ))}
            </select>
            {groupsOfLinks.map(([title, names]) => (
              <div className="nav-section" key={title}>
                <span>{title}</span>
                {names
                  .map((name) => menus.find((menu) => menu.name === name))
                  .filter((menu) => menu !== undefined)
                  .map(({ name, icon: Icon }) => (
                    <button
                      key={name}
                      aria-current={tab === name ? "page" : undefined}
                      onClick={() => setTab(name)}
                    >
                      <Icon size={16} />
                      {name}
                    </button>
                  ))}
              </div>
            ))}
          </nav>
          <div className="account">
            <KeyRound size={16} />
            <strong>{session.username}</strong>
            <button
              disabled={logout.isPending}
              onClick={() => logout.mutate()}
              aria-label="Sign out"
              title="Sign out"
            >
              <LogOut size={17} />
            </button>
          </div>
        </aside>
        <div className="workspace-content">
          <header>
            <Breadcrumbs items={breadcrumbItems} />
            <div className="launcher-controls">
              <WorkspaceTools
                sections={toolSections}
                environments={toolEnvironments}
                session={session}
                navigate={navigateFromTools}
              />
              {session.global &&
                ((spokes.data?.length ?? 0) > 0 || isRemote) && (
                  <label className="launcher-switch">
                    Launcher
                    <select
                      aria-label="Active launcher"
                      value={launcherKey}
                      onChange={(e) => changeLauncher(e.target.value)}
                    >
                      <option value="">Local launcher</option>
                      {unresolved && (
                        <option value={launcherKey} disabled>
                          {spokes.isSuccess
                            ? `${launcherKey} (unlinked)`
                            : launcherKey}
                        </option>
                      )}
                      {(spokes.data ?? []).map((spoke) => (
                        <option key={spoke.key} value={spoke.key}>
                          {spoke.name}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              {session.global && spokes.isError && (
                <span className="launcher-switch-error" role="status">
                  <span>
                    {isRemote || (spokes.data?.length ?? 0) > 0
                      ? "Spoke list unavailable"
                      : "Launchers unavailable"}
                  </span>
                  <button
                    type="button"
                    disabled={spokes.isFetching}
                    onClick={() => void spokes.refetch()}
                  >
                    {spokes.isFetching ? "Retrying…" : "Retry"}
                  </button>
                </span>
              )}
              {isRemote ? (
                <span className="local remote-pill">
                  <i />
                  {tab === "Fleet" ? "Other sections" : "Remote"} ·{" "}
                  {launcherLabel}
                </span>
              ) : (
                <Local />
              )}
            </div>
          </header>
          <StatusRegion visuallyHidden className="route-announcer">
            {routeAnnouncement}
          </StatusRegion>
          <main id="main-content" tabIndex={-1} ref={mainContentRef}>
            {isRemote && tab !== "Fleet" && (
              <div className="remote-banner" role="status">
                <strong>
                  {spokes.isSuccess && unresolved
                    ? "Unlinked remote launcher"
                    : "Remote launcher"}
                </strong>
                <span>
                  {spokes.isSuccess && unresolved ? (
                    <>
                      <strong>{launcherLabel}</strong> is not linked to this
                      hub. It may have been removed or renamed; return to the
                      local launcher or choose another linked launcher.
                    </>
                  ) : (
                    <>
                      Managing <strong>{launcherLabel}</strong> through the
                      local hub. Actions are relayed server-side and audited on
                      that node.
                    </>
                  )}
                </span>
                <button type="button" onClick={() => changeLauncher("")}>
                  Return to local launcher
                </button>
              </div>
            )}
            {launcherReady &&
              tab !== "Fleet" &&
              events.status !== "connected" &&
              (!requiresOverview || !error || (offline && data)) && (
                <div
                  className={
                    "connection-banner " +
                    (events.status === "reconnecting" ? "warning" : "error")
                  }
                  role={events.status === "reconnecting" ? "status" : "alert"}
                >
                  <strong>
                    {events.status === "unauthorized"
                      ? "Session expired"
                      : offline || events.status === "offline"
                        ? "Offline"
                        : "Reconnecting"}
                  </strong>
                  <span>
                    {launcherLabel} ·{" "}
                    {events.status === "unauthorized"
                      ? "Sign in again or retry to restore live updates."
                      : offline
                        ? "Live updates are offline. Displayed data may be stale. Reconnect before saving changes."
                        : events.status === "offline"
                          ? "Live updates are offline. Displayed data may be stale."
                          : `Live event stream interrupted. Retrying in ${Math.round(events.backoffMs / 1000)}s.`}
                    {dataUpdatedAt || events.lastConnectedAt
                      ? " Last successful sync " +
                        new Date(
                          dataUpdatedAt || events.lastConnectedAt!,
                        ).toLocaleString() +
                        "."
                      : ""}
                  </span>
                  <button type="button" onClick={retryConnection}>
                    Reconnect
                  </button>
                </div>
              )}
            <div className="panel" key={syncedLauncher || "local"}>
              <ErrorBoundary
                resetKey={[
                  syncedLauncher,
                  tab,
                  selected,
                  route.application,
                  route.view,
                  route.sub,
                ].join(":")}
              >
                <Feedback error={logout.error} />
                {!launcherReady && (
                  <p role="status" aria-busy="true">
                    Switching launcher…
                  </p>
                )}
                {launcherReady && requiresOverview && !data && !error && (
                  <p role="status" aria-busy="true">
                    Loading workspace…
                  </p>
                )}
                {launcherReady && requiresOverview && error && !data && (
                  <StateView
                    as="section"
                    tone="error"
                    title={`${isRemote ? launcherLabel : "Local launcher"} unavailable`}
                    actions={
                      <>
                        <button
                          type="button"
                          disabled={isFetching}
                          onClick={retryConnection}
                        >
                          Retry connection
                        </button>
                        {launcherKey && (
                          <button
                            type="button"
                            onClick={() => changeLauncher("")}
                          >
                            Return to local launcher
                          </button>
                        )}
                      </>
                    }
                  >
                    <p className="connection-banner">
                      {launcherLabel} · {error.message}
                    </p>
                    <p>
                      Check failed at{" "}
                      {new Date(errorUpdatedAt).toLocaleTimeString()}
                      {dataUpdatedAt
                        ? " · Last connected " +
                          new Date(dataUpdatedAt).toLocaleString()
                        : ""}
                    </p>
                  </StateView>
                )}
                {launcherReady &&
                  !offline &&
                  requiresOverview &&
                  data &&
                  error && (
                    <div className="error query-error" role="alert">
                      <div>
                        <strong>
                          {isRemote ? launcherLabel : "Local launcher"}{" "}
                          unavailable
                        </strong>
                        <p>{error.message}</p>
                        <p>
                          Check failed at{" "}
                          {new Date(errorUpdatedAt).toLocaleTimeString()}
                          {dataUpdatedAt
                            ? " · Last connected " +
                              new Date(dataUpdatedAt).toLocaleString()
                            : ""}
                        </p>
                      </div>
                      <div className="actions">
                        <button
                          type="button"
                          disabled={isFetching}
                          onClick={() => void refetch()}
                        >
                          {isFetching ? "Retrying…" : "Retry connection"}
                        </button>
                        {launcherKey && (
                          <button
                            type="button"
                            onClick={() => changeLauncher("")}
                          >
                            Return to local launcher
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                {launcherReady &&
                  (!requiresOverview || data) &&
                  (unavailable ? (
                    <section className="empty">
                      {invalidScope || invalidLauncher ? (
                        <>
                          <h1>
                            {invalidScope && invalidLauncher
                              ? "Link is invalid"
                              : invalidScope
                                ? "Policy link is invalid"
                                : "Launcher link is invalid"}
                          </h1>
                          <p>
                            {invalidScope && invalidLauncher
                              ? "The launcher and policy scope in this link are not valid. No policy or remote launcher was selected."
                              : invalidScope
                                ? "The policy scope in this link is not valid. No policy was loaded or changed. Choose where to go next."
                                : "The launcher in this link is not valid. No remote launcher was selected. Choose where to go next."}
                          </p>
                          <div className="actions">
                            {invalidScope && route.section === "SecOps" && (
                              <>
                                {session.global && (
                                  <button
                                    className="primary"
                                    onClick={() => openPolicyScope("")}
                                  >
                                    Open Global policy
                                  </button>
                                )}
                                {editableEnvs.map((env, index) => (
                                  <button
                                    key={env.key}
                                    className={
                                      !session.global && index === 0
                                        ? "primary"
                                        : ""
                                    }
                                    onClick={() => openPolicyScope(env.key)}
                                  >
                                    Open {env.name} policy
                                  </button>
                                ))}
                              </>
                            )}
                            {invalidScope &&
                              route.section === "Shared secrets" &&
                              session.global && (
                                <button
                                  className="primary"
                                  onClick={() => openPolicyScope("")}
                                >
                                  Open shared secrets
                                </button>
                              )}
                            {invalidLauncher && (
                              <button
                                className={invalidScope ? "" : "primary"}
                                onClick={() => changeLauncher("")}
                              >
                                Continue with local launcher
                              </button>
                            )}
                            <button onClick={() => setTab("Environments")}>
                              Return to environments
                            </button>
                          </div>
                        </>
                      ) : (
                        <>
                          <h1>Destination unavailable</h1>
                          <p>
                            This link is unavailable for your account or no
                            longer exists.
                          </p>
                          <button onClick={() => setTab("Environments")}>
                            Return to environments
                          </button>
                        </>
                      )}
                    </section>
                  ) : (
                    <Suspense fallback={<p role="status">Loading section…</p>}>
                      {tab === "Fleet" && session.global ? (
                        <Fleet session={session} />
                      ) : tab === "Security" ? (
                        <Security session={session} />
                      ) : data ? (
                        current ? (
                          route.view === "databases" &&
                          (admin || role === "operator") ? (
                            <Databases
                              key={current.key}
                              env={current}
                              session={session}
                              back={() => navigateRoute({ view: "" })}
                            />
                          ) : route.view === "sources" && admin ? (
                            <Sources
                              key={current.key}
                              session={session}
                              env={current}
                              back={() => navigateRoute({ view: "" })}
                            />
                          ) : (
                            <Applications
                              key={current.key}
                              application={route.application}
                              env={current}
                              session={session}
                              viewChange={(view) => navigateRoute({ view })}
                              back={() => select("")}
                            />
                          )
                        ) : tab === "Metrics" ? (
                          <Metrics session={session} />
                        ) : tab === "SecOps" ? (
                          <Traffic
                            session={session}
                            environments={data.environments}
                          />
                        ) : tab === "Alerts" ? (
                          <Alerts
                            session={session}
                            environments={data.environments}
                          />
                        ) : tab === "Shared secrets" && session.global ? (
                          <SharedSecrets
                            session={session}
                            environments={data.environments}
                          />
                        ) : tab === "Users" && session.global ? (
                          <Access
                            session={session}
                            environments={data.environments}
                          />
                        ) : tab === "Audit log" && session.global ? (
                          <Audit session={session} />
                        ) : tab === "Public status" && session.global ? (
                          <PublicStatus session={session} />
                        ) : tab === "Installation" ? (
                          <>
                            <h1>Installation</h1>
                            <p>
                              Check how this launcher is running and where it
                              listens.
                            </p>
                            {session.global && (
                              <JumpTo
                                sections={{
                                  diagnostics: "Diagnostics",
                                  "launcher-logs": "Logs",
                                  service: "Host service",
                                  "launcher-updates": "Updates",
                                  runtimes: "Runtimes",
                                }}
                              />
                            )}
                            <dl>
                              {Object.entries(
                                isRemote
                                  ? {
                                      "Remote launcher": launcherLabel,
                                      Version: data.version || "Unavailable",
                                      "Admin listener": data.address,
                                      "Public listener":
                                        data.publicAddress || "Unavailable",
                                      Database:
                                        "SQLite · schema " + data.schema,
                                      "Reserved ports":
                                        data.firstPort + "–" + data.lastPort,
                                      "Environment port block":
                                        data.blockSize + " ports",
                                      "Local hub account": session.username,
                                      "Local hub version": session.version,
                                    }
                                  : {
                                      Version: data.version || session.version,
                                      "Admin listener": data.address,
                                      "Public listener":
                                        data.publicAddress || "Unavailable",
                                      Database:
                                        "SQLite · schema " + data.schema,
                                      "Reserved ports":
                                        data.firstPort + "–" + data.lastPort,
                                      "Environment port block":
                                        data.blockSize + " ports",
                                      "Signed in as": session.username,
                                    },
                              ).map(([k, v]) => (
                                <div key={k}>
                                  <dt>{k}</dt>
                                  <dd>{v}</dd>
                                </div>
                              ))}
                            </dl>
                            {session.global && (
                              <Diagnostics session={session} />
                            )}
                            {session.global && (
                              <LauncherLogs session={session} />
                            )}
                            {session.global && (
                              <HostService session={session} />
                            )}
                            {session.global && <Updates session={session} />}
                            {session.global && (
                              <RuntimeList session={session} />
                            )}
                          </>
                        ) : (
                          <>
                            <div className="titlebar">
                              <h1>Environments</h1>
                              <datalist id="environment-groups">
                                {groups
                                  .filter(([label]) => label)
                                  .map(([label]) => (
                                    <option value={label} key={label} />
                                  ))}
                              </datalist>
                              {session.global && (
                                <div className="flex flex-wrap gap-2">
                                  <Transfer
                                    csrf={session.csrf}
                                    environments={data.environments}
                                  />
                                  {data.environments.length > 0 && (
                                    <NewEnvironment
                                      global={session.global}
                                      csrf={session.csrf}
                                    />
                                  )}
                                </div>
                              )}
                            </div>
                            {data.environments.length > 0 && (
                              <p>
                                Open Applications in an environment to add the
                                first application or manage the whole list.
                                Select an existing app to open it directly.
                              </p>
                            )}
                            {data.environments.length === 0 ? (
                              <div className="empty">
                                <Box size={38} />
                                <h2>No environments yet</h2>
                                <p>
                                  {session.global
                                    ? "An environment groups applications that belong together. Start with a name like Testing or Production."
                                    : "No environments have been assigned to you."}
                                </p>
                                {session.global && (
                                  <NewEnvironment
                                    first
                                    global
                                    csrf={session.csrf}
                                  />
                                )}
                              </div>
                            ) : (
                              groups.map(([label, items]) => (
                                <div key={label} className="env-group">
                                  {label && (
                                    <h2 className="group-title">{label}</h2>
                                  )}
                                  <div className="rows">
                                    {items.map((e) => (
                                      <div
                                        key={e.key}
                                        className="env environment-row"
                                      >
                                        <div className="badge">
                                          <Layers3 size={17} />
                                        </div>
                                        <div>
                                          {label ? (
                                            <h3 className="row-title">
                                              {e.name}
                                            </h3>
                                          ) : (
                                            <h2 className="row-title">
                                              {e.name}
                                            </h2>
                                          )}
                                          <code>{e.key}</code>
                                          {e.paused && (
                                            <small> · Stopped</small>
                                          )}
                                          {e.stableOnly && (
                                            <small> · Stable only</small>
                                          )}
                                        </div>
                                        <span>
                                          Ports {e.port}–
                                          {e.port + data.blockSize - 1}
                                        </span>
                                        <div className="env-actions">
                                          <RowActionButton
                                            context={e.name}
                                            onClick={() => select(e.key)}
                                          >
                                            Applications
                                          </RowActionButton>
                                          {(session.global ||
                                            session.roles?.[e.key] ===
                                              "admin") && (
                                            <NewEnvironment
                                              global={session.global}
                                              env={e}
                                              csrf={session.csrf}
                                            />
                                          )}
                                          {session.global && (
                                            <>
                                              <MoveBlock
                                                env={e}
                                                blocks={availableBlocks}
                                                blockSize={data.blockSize}
                                                csrf={session.csrf}
                                              />
                                              <DeleteEnvironment
                                                env={e}
                                                csrf={session.csrf}
                                              />
                                            </>
                                          )}
                                        </div>
                                        <AppDirectory env={e} />
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              ))
                            )}
                          </>
                        )
                      ) : null}
                      <RouteCommitSentinel
                        routeKey={routeKey}
                        onCommit={handleRouteCommit}
                      />
                    </Suspense>
                  ))}
              </ErrorBoundary>
            </div>
          </main>
        </div>
      </div>
    </LauncherProvider>
  );
}
