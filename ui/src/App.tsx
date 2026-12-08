import {
  Alert,
  Box,
  Button,
  Drawer,
  Group,
  Loader,
  MantineProvider,
  Stack,
  Text,
  useMantineColorScheme,
} from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { Notifications, notifications } from '@mantine/notifications';
import { Spotlight, spotlight, type SpotlightActionData } from '@mantine/spotlight';
import {
  ArrowLeft,
  ChevronRight,
  Database,
  FolderTree,
  Search,
  Server,
  Shield,
  Terminal,
  Wrench,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { LauncherApiClient } from './api/client';
import type {
  AppMaintenance,
  AppRecord,
  AppStatusResponse,
  ColorSchemeChoice,
  EnvironmentRecord,
  FleetNodeSummary,
  SessionInfo,
  ToolsSection,
} from './api/types';
import { ApplicationPane } from './components/ApplicationPane';
import { AuthGate } from './components/AuthGate';
import { DetailPane } from './components/DetailPane';
import { EnvironmentPane } from './components/EnvironmentPane';
import { ToolsView } from './components/ToolsView';
import { TopBar } from './components/TopBar';
import { oceanCssVariablesResolver, oceanTheme } from './theme';

type ViewportMode = 'wide' | 'laptop' | 'tablet' | 'compact';
type CompactStage = 'environments' | 'applications' | 'detail';

function useViewportMode(): ViewportMode {
  const isWide = useMediaQuery('(min-width: 1280px)');
  const isLaptop = useMediaQuery('(min-width: 1024px) and (max-width: 1279px)');
  const isTablet = useMediaQuery('(min-width: 768px) and (max-width: 1023px)');

  if (isWide) {
    return 'wide';
  }
  if (isLaptop) {
    return 'laptop';
  }
  if (isTablet) {
    return 'tablet';
  }
  return 'compact';
}

function envLabel(env: EnvironmentRecord): string {
  return env.displayName?.trim() || env.slug;
}

function appLabel(app: AppRecord): string {
  return app.displayName?.trim() || app.name;
}

function initialIsToolsRoute(): boolean {
  if (typeof window === 'undefined') {
    return false;
  }
  return window.location.pathname.endsWith('/tools');
}

function WorkspaceShell() {
  const { setColorScheme } = useMantineColorScheme();
  const viewportMode = useViewportMode();

  const [colorChoice, setColorChoice] = useState<ColorSchemeChoice>('auto');
  const [activeNodeId, setActiveNodeId] = useState<string>('local');
  const [isToolsView, setIsToolsView] = useState<boolean>(initialIsToolsRoute);
  const [toolsSection, setToolsSection] = useState<ToolsSection>('fleet');

  const [session, setSession] = useState<SessionInfo | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [sessionError, setSessionError] = useState<string | null>(null);

  const [fleetNodes, setFleetNodes] = useState<FleetNodeSummary[]>([]);
  const [environments, setEnvironments] = useState<EnvironmentRecord[]>([]);
  const [appsByEnv, setAppsByEnv] = useState<Record<string, AppRecord[]>>({});
  const [statusesByAppId, setStatusesByAppId] = useState<
    Record<string, AppStatusResponse>
  >({});
  const [maintenanceByAppId, setMaintenanceByAppId] = useState<
    Record<string, AppMaintenance>
  >({});

  const [selectedEnvSlug, setSelectedEnvSlug] = useState<string | null>(null);
  const [selectedAppName, setSelectedAppName] = useState<string | null>(null);

  const [railCollapsed, setRailCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [compactStage, setCompactStage] = useState<CompactStage>('environments');

  const api = useMemo(() => new LauncherApiClient(activeNodeId), [activeNodeId]);
  const hubApi = useMemo(() => new LauncherApiClient('local'), []);

  const handleChangeColorChoice = (next: ColorSchemeChoice) => {
    setColorChoice(next);
    setColorScheme(next);
  };

  const navigateTools = useCallback((open: boolean, sec?: ToolsSection) => {
    setIsToolsView(open);
    if (sec) {
      setToolsSection(sec);
    }
    if (typeof window !== 'undefined') {
      const targetPath = open ? '/neosco-launcher/tools' : '/neosco-launcher/';
      if (window.location.pathname !== targetPath) {
        window.history.pushState({}, '', targetPath);
      }
    }
  }, []);

  const bootstrapSession = useCallback(async () => {
    setSessionLoading(true);
    setSessionError(null);
    try {
      if (typeof window !== 'undefined') {
        const params = new URLSearchParams(window.location.search);
        const ott = params.get('oneTimeToken');
        if (ott) {
          await hubApi.exchangeOneTimeToken(ott);
          params.delete('oneTimeToken');
          const cleanQs = params.toString();
          const nextUrl = `${window.location.pathname}${cleanQs ? `?${cleanQs}` : ''}`;
          window.history.replaceState({}, '', nextUrl);
        }
      }
      const sess = await hubApi.getSession();
      setSession(sess);
    } catch (err) {
      setSessionError(
        err instanceof Error ? err.message : 'Unable to reach Neosco Launcher API.',
      );
    } finally {
      setSessionLoading(false);
    }
  }, [hubApi]);

  useEffect(() => {
    void bootstrapSession();
  }, [bootstrapSession]);

  const refreshFleetNodes = useCallback(async () => {
    if (!session?.authenticated) {
      return;
    }
    try {
      const nodes = await hubApi.listFleetNodes();
      setFleetNodes(nodes);
    } catch {
      // Fleet optional if unreachable
    }
  }, [hubApi, session?.authenticated]);

  const refreshWorkspace = useCallback(async () => {
    if (!session?.authenticated) {
      return;
    }
    try {
      const envs = await api.listEnvironments();
      setEnvironments((prev) => keepIfSame(prev, envs));

      let nextEnvSlug = selectedEnvSlug;
      if (!nextEnvSlug || !envs.some((e) => e.slug === nextEnvSlug)) {
        nextEnvSlug = envs[0]?.slug ?? null;
        setSelectedEnvSlug(nextEnvSlug);
      }

      const appEntries = await Promise.all(
        envs.map(async (env) => {
          const list = await api.listApps(env.slug).catch(() => [] as AppRecord[]);
          return [env.slug, list] as const;
        }),
      );
      const nextAppsByEnv: Record<string, AppRecord[]> = {};
      for (const [slug, list] of appEntries) {
        nextAppsByEnv[slug] = list;
      }
      setAppsByEnv((prev) => keepIfSame(prev, nextAppsByEnv));

      const selectedEnvApps = nextEnvSlug ? nextAppsByEnv[nextEnvSlug] ?? [] : [];
      let nextAppName = selectedAppName;
      if (!nextAppName || !selectedEnvApps.some((a) => a.name === nextAppName)) {
        nextAppName = selectedEnvApps[0]?.name ?? null;
        setSelectedAppName(nextAppName);
      }

      if (nextEnvSlug && selectedEnvApps.length > 0) {
        const statusPairs = await Promise.all(
          selectedEnvApps.map(async (app) => {
            const [st, maint] = await Promise.all([
              api.appStatus(nextEnvSlug, app.name).catch(() => null),
              api.getAppMaintenance(nextEnvSlug, app.name).catch(() => null),
            ]);
            return { appId: app.id, st, maint };
          }),
        );
        const nextStatuses: Record<string, AppStatusResponse> = {};
        const nextMaint: Record<string, AppMaintenance> = {};
        for (const item of statusPairs) {
          if (item.st) {
            nextStatuses[item.appId] = item.st;
          }
          if (item.maint) {
            nextMaint[item.appId] = item.maint;
          }
        }
        setStatusesByAppId((prev) => keepIfSame(prev, nextStatuses));
        setMaintenanceByAppId((prev) => keepIfSame(prev, nextMaint));
      } else {
        setStatusesByAppId({});
        setMaintenanceByAppId({});
      }
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to load workspace state',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  }, [api, selectedAppName, selectedEnvSlug, session?.authenticated]);

  useEffect(() => {
    if (session?.authenticated) {
      void refreshFleetNodes();
      void refreshWorkspace();
    }
  }, [refreshFleetNodes, refreshWorkspace, session?.authenticated]);

  // Keep runtime state (starting → running, crashes, health) current without user action.
  // Unchanged records keep their identity (keepIfSame), so open forms are not reset.
  useEffect(() => {
    if (!session?.authenticated) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void refreshWorkspace();
      }
    }, WORKSPACE_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshWorkspace, session?.authenticated]);

  const handleSwitchNode = (nodeId: string) => {
    setActiveNodeId(nodeId);
    setSelectedEnvSlug(null);
    setSelectedAppName(null);
    setCompactStage('environments');
  };

  const selectedEnv =
    environments.find((e) => e.slug === selectedEnvSlug) ?? null;
  const currentEnvApps = selectedEnv ? appsByEnv[selectedEnv.slug] ?? [] : [];
  const selectedApp =
    currentEnvApps.find((a) => a.name === selectedAppName) ?? null;
  const selectedAppStatus = selectedApp
    ? statusesByAppId[selectedApp.id] ?? null
    : null;

  const breadcrumbItems: Array<{ label: string; onClick?: () => void }> = [];
  if (isToolsView) {
    breadcrumbItems.push({
      label: 'Workspace',
      onClick: () => navigateTools(false),
    });
    breadcrumbItems.push({ label: 'Tools' });
  } else {
    if (selectedEnv) {
      breadcrumbItems.push({
        label: envLabel(selectedEnv),
        onClick: () => setCompactStage('applications'),
      });
    }
    if (selectedApp) {
      breadcrumbItems.push({ label: appLabel(selectedApp) });
    }
  }

  const spotlightActions: SpotlightActionData[] = useMemo(() => {
    const actions: SpotlightActionData[] = [
      {
        id: 'cmd-tools-fleet',
        label: 'Tools: Fleet & Remote Launchers',
        description: 'View linked launchers, run bulk updates, or manage relay tokens',
        leftSection: <Server size={16} />,
        onClick: () => navigateTools(true, 'fleet'),
      },
      {
        id: 'cmd-tools-security',
        label: 'Tools: SecOps, WAF & Unified Blocklist',
        description: 'Inspect blocked IPs, rules pipeline, and live security events',
        leftSection: <Shield size={16} />,
        onClick: () => navigateTools(true, 'security'),
      },
      {
        id: 'cmd-tools-drivers',
        label: 'Tools: Database Drivers & Oracle Instant Client',
        description: 'Check or install Oracle Instant Client driver',
        leftSection: <Database size={16} />,
        onClick: () => navigateTools(true, 'drivers'),
      },
      {
        id: 'cmd-tools-updates',
        label: 'Tools: Launcher Updates',
        description: 'Check for signed launcher updates',
        leftSection: <Wrench size={16} />,
        onClick: () => navigateTools(true, 'updates'),
      },
    ];

    for (const env of environments) {
      actions.push({
        id: `env-${env.slug}`,
        label: `Environment: ${envLabel(env)}`,
        description: env.slug,
        leftSection: <FolderTree size={16} />,
        onClick: () => {
          navigateTools(false);
          setSelectedEnvSlug(env.slug);
          setCompactStage('applications');
        },
      });
      for (const app of appsByEnv[env.slug] ?? []) {
        actions.push({
          id: `app-${app.id}`,
          label: `${appLabel(app)} (${envLabel(env)})`,
          description: `${app.kind} · ${app.name}`,
          leftSection: <Terminal size={16} />,
          onClick: () => {
            navigateTools(false);
            setSelectedEnvSlug(env.slug);
            setSelectedAppName(app.name);
            setCompactStage('detail');
          },
        });
      }
    }

    return actions;
  }, [appsByEnv, environments, navigateTools]);

  if (sessionLoading) {
    return (
      <Stack align="center" justify="center" h="100vh" gap="sm">
        <Loader />
        <Text size="sm" c="dimmed">
          Connecting to Neosco Launcher…
        </Text>
      </Stack>
    );
  }

  if (sessionError) {
    return (
      <Stack align="center" justify="center" h="100vh" p="md">
        <Alert color="red" title="Launcher Unreachable" maw={440}>
          <Stack gap="sm">
            <Text size="sm">{sessionError}</Text>
            <Button size="xs" onClick={() => bootstrapSession()}>
              Retry Connection
            </Button>
          </Stack>
        </Alert>
      </Stack>
    );
  }

  if (!session) {
    return (
      <Stack align="center" justify="center" h="100vh" p="md">
        <Alert color="red" title="Session Unavailable" maw={440}>
          <Button size="xs" onClick={() => bootstrapSession()}>
            Retry Connection
          </Button>
        </Alert>
      </Stack>
    );
  }

  if (session.setupRequired || !session.authenticated) {
    return (
      <AuthGate
        api={hubApi}
        session={session}
        onAuthenticated={() => {
          void bootstrapSession();
        }}
      />
    );
  }

  const compactBackLabel =
    !isToolsView && viewportMode === 'compact' && compactStage !== 'environments'
      ? 'Back'
      : null;

  const handleCompactBack = () => {
    if (compactStage === 'detail') {
      setCompactStage('applications');
    } else if (compactStage === 'applications') {
      setCompactStage('environments');
    }
  };

  const environmentsPane = (
    <EnvironmentPane
      api={api}
      environments={environments}
      appsByEnv={appsByEnv}
      selectedEnvSlug={selectedEnvSlug}
      onSelectEnv={(slug) => {
        setSelectedEnvSlug(slug);
        setSelectedAppName(null);
        setCompactStage('applications');
      }}
      onRefresh={refreshWorkspace}
    />
  );

  const applicationsPane = (
    <ApplicationPane
      api={api}
      envSlug={selectedEnvSlug}
      apps={currentEnvApps}
      statusesByAppId={statusesByAppId}
      maintenanceByAppId={maintenanceByAppId}
      selectedAppName={selectedAppName}
      onSelectApp={(name) => {
        setSelectedAppName(name);
        setCompactStage('detail');
        setDrawerOpen(false);
      }}
      onRefresh={refreshWorkspace}
    />
  );

  const detailPane = (
    <Box data-testid="detail-pane">
      <DetailPane
        api={api}
        environment={selectedEnv}
        app={selectedApp}
        status={selectedAppStatus}
        isNarrowViewport={viewportMode === 'compact'}
        onRefresh={refreshWorkspace}
      />
    </Box>
  );

  return (
    <Box>
      <Spotlight
        actions={spotlightActions}
        nothingFound="No matching environments, applications, or commands"
        highlightQuery
        shortcut={['mod + K']}
        searchProps={{
          leftSection: <Search size={16} />,
          placeholder: 'Search environments, apps, or commands...',
        }}
      />

      <TopBar
        session={session}
        activeNodeId={activeNodeId}
        fleetNodes={fleetNodes}
        onSwitchNode={handleSwitchNode}
        breadcrumbItems={breadcrumbItems}
        isToolsView={isToolsView}
        onToggleTools={() => navigateTools(!isToolsView)}
        onOpenSpotlight={() => spotlight.open()}
        colorChoice={colorChoice}
        onChangeColorChoice={handleChangeColorChoice}
        onLogout={() =>
          hubApi.logout().then(() => {
            void bootstrapSession();
          })
        }
        showRailToggle={!isToolsView && viewportMode === 'laptop'}
        railCollapsed={railCollapsed}
        onToggleRail={() => setRailCollapsed((c) => !c)}
        showDrawerTrigger={!isToolsView && viewportMode === 'tablet'}
        onOpenNavDrawer={() => setDrawerOpen(true)}
        compactBackLabel={compactBackLabel}
        onCompactBack={handleCompactBack}
      />

      <Box p="md" className="ocean-shell-body">
        {isToolsView ? (
          <ToolsView
            api={api}
            section={toolsSection}
            onSelectSection={setToolsSection}
            environments={environments}
            appsByEnv={appsByEnv}
            activeNodeId={activeNodeId}
            onSwitchNode={handleSwitchNode}
            isNarrowViewport={viewportMode === 'compact'}
            onRefreshWorkspace={refreshWorkspace}
          />
        ) : viewportMode === 'wide' ? (
          <Box
            style={{
              display: 'grid',
              gridTemplateColumns: '280px 310px minmax(0, 1fr)',
              gap: '1rem',
              alignItems: 'start',
            }}
          >
            <Box className="ocean-pane" p="sm">
              {environmentsPane}
            </Box>
            <Box className="ocean-pane" p="sm">
              {applicationsPane}
            </Box>
            <Box>{detailPane}</Box>
          </Box>
        ) : viewportMode === 'laptop' ? (
          <Box
            style={{
              display: 'grid',
              gridTemplateColumns: railCollapsed
                ? '300px minmax(0, 1fr)'
                : '260px 280px minmax(0, 1fr)',
              gap: '1rem',
              alignItems: 'start',
            }}
          >
            {!railCollapsed ? (
              <Box className="ocean-pane" p="sm">
                {environmentsPane}
              </Box>
            ) : null}
            <Box className="ocean-pane" p="sm">
              {applicationsPane}
            </Box>
            <Box>{detailPane}</Box>
          </Box>
        ) : viewportMode === 'tablet' ? (
          <>
            <Drawer
              opened={drawerOpen}
              onClose={() => setDrawerOpen(false)}
              title="Environments & Applications"
              size="lg"
            >
              <Stack gap="md">
                {environmentsPane}
                {applicationsPane}
              </Stack>
            </Drawer>
            {detailPane}
          </>
        ) : (
          <Stack gap="sm">
            {compactStage === 'environments' ? (
              <>
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Step 1 of 3: Select Environment
                  </Text>
                  <Button
                    size="xs"
                    variant="light"
                    rightSection={<ChevronRight size={14} />}
                    onClick={() => setCompactStage('applications')}
                  >
                    View applications
                  </Button>
                </Group>
                {environmentsPane}
              </>
            ) : null}

            {compactStage === 'applications' ? (
              <>
                <Group justify="space-between">
                  <Button
                    size="xs"
                    variant="subtle"
                    leftSection={<ArrowLeft size={14} />}
                    onClick={() => setCompactStage('environments')}
                  >
                    Environments
                  </Button>
                  <Button
                    size="xs"
                    variant="light"
                    rightSection={<ChevronRight size={14} />}
                    onClick={() => setCompactStage('detail')}
                  >
                    Open detail workspace
                  </Button>
                </Group>
                {applicationsPane}
              </>
            ) : null}

            {compactStage === 'detail' ? detailPane : null}
          </Stack>
        )}
      </Box>
    </Box>
  );
}

const WORKSPACE_POLL_MS = 5_000;

/** Returns `prev` when `next` has identical content, so React state keeps its identity. */
function keepIfSame<T>(prev: T, next: T): T {
  return JSON.stringify(prev) === JSON.stringify(next) ? prev : next;
}

export function App() {
  return (
    <MantineProvider
      theme={oceanTheme}
      cssVariablesResolver={oceanCssVariablesResolver}
      defaultColorScheme="auto"
    >
      <Notifications position="top-right" />
      <WorkspaceShell />
    </MantineProvider>
  );
}
