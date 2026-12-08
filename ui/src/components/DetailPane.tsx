import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Divider,
  Group,
  Modal,
  PasswordInput,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  Activity,
  AlertTriangle,
  Database,
  FileCode2,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Save,
  Shield,
  Square,
  Terminal,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { ApiClientError, type LauncherApiClient } from '../api/client';
import type {
  AppMaintenance,
  AppRecord,
  AppStatusResponse,
  EnvironmentRecord,
  ErrorPageRecord,
  MaintenanceWindow,
  SecretMetadata,
  SecurityRuleRecord,
} from '../api/types';
import { BackupsTab } from './BackupsTab';
import { describeRuleConfig, ruleKindLabel, SecurityRulesPanel } from './SecurityRuleEditor';
import { QueryTab } from './QueryTab';

interface DetailPaneProps {
  api: LauncherApiClient;
  environment: EnvironmentRecord | null;
  app: AppRecord | null;
  status: AppStatusResponse | null;
  isNarrowViewport?: boolean;
  onRefresh: () => Promise<void>;
}

function appDisplayTitle(app: AppRecord): string {
  return app.displayName?.trim() || app.name;
}

function envDisplayTitle(env: EnvironmentRecord): string {
  return env.displayName?.trim() || env.slug;
}

function statusBadgeColor(state?: string | null): string {
  switch (state) {
    case 'RUNNING':
      return 'teal';
    case 'STARTING':
    case 'STOPPING':
      return 'yellow';
    case 'UNHEALTHY':
    case 'CRASH_LOOP':
      return 'red';
    default:
      return 'gray';
  }
}

export function DetailPane({
  api,
  environment,
  app,
  status,
  isNarrowViewport,
  onRefresh,
}: DetailPaneProps) {
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Deploy / Rollback / Downtime Confirmation modals
  const [deployOpen, setDeployOpen] = useState(false);
  const [deployVersion, setDeployVersion] = useState('');
  const [deploySource, setDeploySource] = useState('');
  const [deployLocalPath, setDeployLocalPath] = useState('');
  const [deployConfirmDowntime, setDeployConfirmDowntime] = useState(false);

  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [rollbackTargetVersion, setRollbackTargetVersion] = useState('');
  const [rollbackForce, setRollbackForce] = useState(false);
  const [rollbackConfirmDowntime, setRollbackConfirmDowntime] = useState(false);

  const [reloadConfirmOpen, setReloadConfirmOpen] = useState(false);
  const [deleteAppOpen, setDeleteAppOpen] = useState(false);

  // Settings tab state
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editAlias, setEditAlias] = useState('');
  const [editDomains, setEditDomains] = useState('');
  const [editPublicVisible, setEditPublicVisible] = useState(true);
  const [editCanonicalOnly, setEditCanonicalOnly] = useState(false);
  const [editParallelInstances, setEditParallelInstances] = useState(true);
  const [editSettingsJson, setEditSettingsJson] = useState('{}');

  // Secrets state (environment-scoped)
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [newSecretName, setNewSecretName] = useState('');
  const [newSecretValue, setNewSecretValue] = useState('');

  // Scoped SecOps + Error pages state
  const [allRules, setAllRules] = useState<SecurityRuleRecord[]>([]);
  const [geoipLoaded, setGeoipLoaded] = useState(false);
  const [appErrorPages, setAppErrorPages] = useState<ErrorPageRecord[]>([]);
  const [errStatusCode, setErrStatusCode] = useState('503');
  const [errTemplateHtml, setErrTemplateHtml] = useState(
    '<html><body><h1>{{status}} {{title}}</h1><p>{{message}}</p></body></html>',
  );

  // Maintenance tab state
  const [appMaint, setAppMaint] = useState<AppMaintenance>({
    enabled: false,
    message: '',
    allowedIps: [],
  });
  const [appMaintAllowedText, setAppMaintAllowedText] = useState('');
  const [envMaintWindows, setEnvMaintWindows] = useState<MaintenanceWindow[]>([]);
  const [winStartsAt, setWinStartsAt] = useState('');
  const [winEndsAt, setWinEndsAt] = useState('');
  const [winReason, setWinReason] = useState('');
  const [winAllowedIps, setWinAllowedIps] = useState('');

  // Logs tab state
  const [logLines, setLogLines] = useState<string[]>([]);
  const [logLimit, setLogLimit] = useState('200');
  const [logFollow, setLogFollow] = useState(false);

  const supportsParallelInstances =
    app?.settings?.supportsParallelInstances !== false;

  // Sync form defaults when selected app changes
  useEffect(() => {
    if (!app) {
      return;
    }
    setEditDisplayName(app.displayName ?? '');
    setEditAlias(app.alias ?? '');
    setEditDomains((app.domains ?? []).join(', '));
    setEditPublicVisible(app.publicStatusVisible ?? true);
    setEditCanonicalOnly(app.canonicalDomainOnly ?? false);
    setEditParallelInstances(app.settings?.supportsParallelInstances !== false);
    setEditSettingsJson(JSON.stringify(app.settings ?? {}, null, 2));
    setDeployConfirmDowntime(false);
    setRollbackConfirmDowntime(false);
  }, [app]);

  const loadScopedDetails = useCallback(async () => {
    if (!environment || !app) {
      return;
    }
    try {
      const [
        secList,
        rules,
        secCfg,
        aErrs,
        aMaint,
        eWins,
      ] = await Promise.all([
        api.listSecrets(environment.slug).catch(() => []),
        api.listSecurityRules().catch(() => [] as SecurityRuleRecord[]),
        api.getSecurityConfig().catch(() => null),
        api.getAppErrorPages(environment.slug, app.name).catch(() => []),
        api.getAppMaintenance(environment.slug, app.name).catch(() => ({
          enabled: false,
          message: '',
          allowedIps: [],
        })),
        api.listEnvMaintenance(environment.slug).catch(() => []),
      ]);
      setSecrets(secList);
      setAllRules(Array.isArray(rules) ? rules : []);
      setGeoipLoaded(Boolean((secCfg?.geoipStatus as { loaded?: boolean } | undefined)?.loaded));
      setAppErrorPages(aErrs);
      setAppMaint(aMaint);
      setAppMaintAllowedText((aMaint.allowedIps ?? []).join(', '));
      setEnvMaintWindows(eWins);
    } catch {
      // Handled gracefully per individual call
    }
  }, [api, environment, app]);

  useEffect(() => {
    void loadScopedDetails();
  }, [loadScopedDetails]);

  const fetchLogTail = useCallback(async () => {
    if (!environment || !app) {
      return;
    }
    try {
      const res = await api.getAppLogs(
        environment.slug,
        app.name,
        Number(logLimit) || 200,
      );
      setLogLines(res.lines ?? []);
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to load logs',
        message: err instanceof Error ? err.message : 'Unable to read logs',
      });
    }
  }, [api, environment, app, logLimit]);

  useEffect(() => {
    if (activeTab === 'logs' && app?.kind === 'process') {
      void fetchLogTail();
    }
  }, [activeTab, app?.kind, fetchLogTail]);

  // Live SSE logs follow
  useEffect(() => {
    if (!logFollow || activeTab !== 'logs' || !environment || !app || app.kind !== 'process') {
      return;
    }
    const es = api.openEventSource(
      `/environments/${encodeURIComponent(environment.slug)}/apps/${encodeURIComponent(app.name)}/logs?follow=true&lines=${Number(logLimit) || 100}`,
    );
    // Every (re)connect replays the last N lines first; start from a clean buffer so they are not
    // appended twice.
    const onOpen = () => setLogLines([]);
    es.addEventListener('open', onOpen);
    const onLog = (ev: MessageEvent) => {
      if (typeof ev.data === 'string' && ev.data.length > 0) {
        setLogLines((prev) => [...prev.slice(-999), ev.data]);
      }
    };
    es.addEventListener('log', onLog as EventListener);
    return () => {
      es.removeEventListener('log', onLog as EventListener);
      es.removeEventListener('open', onOpen);
      es.close();
    };
  }, [api, activeTab, logFollow, environment, app, logLimit]);

  if (!environment || !app) {
    return (
      <Card withBorder p="xl" className="ocean-pane-elevated" data-testid="detail-empty">
        <Stack align="center" gap="xs" py="xl">
          <Terminal size={28} />
          <Text fw={600}>Select an application to inspect details</Text>
          <Text size="sm" c="dimmed" ta="center" maw={420}>
            Choose an environment and application from the left panes to view runtime
            telemetry, configuration, security rules, backups, database queries,
            maintenance windows, and live logs.
          </Text>
        </Stack>
      </Card>
    );
  }

  const runtime = status?.runtime ?? null;
  const activeArtifact = status?.activeArtifact ?? null;
  const pendingReload = status?.pendingReload ?? false;

  const appRules = allRules.filter(
    (r) =>
      r.target.scope === 'apps' &&
      r.target.targets.some((t) => t.envSlug === environment.slug && t.appName === app.name),
  );
  const inheritedRules = allRules.filter(
    (r) =>
      r.target.scope === 'global' ||
      (r.target.scope === 'environments' &&
        r.overrideInherited &&
        r.target.targets.includes(environment.slug)),
  );

  const runLifecycleAction = async (action: 'start' | 'stop' | 'restart') => {
    setBusyAction(action);
    try {
      await api.appAction(environment.slug, app.name, action);
      notifications.show({
        color: 'teal',
        title: `Application ${action} requested`,
        message: `${appDisplayTitle(app)} (${environment.slug})`,
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: `Failed to ${action} application`,
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleZeroDowntimeReload = async (confirmDowntime = false) => {
    setBusyAction('reload');
    try {
      await api.reloadApp(environment.slug, app.name, confirmDowntime);
      setReloadConfirmOpen(false);
      notifications.show({
        color: 'teal',
        title: confirmDowntime ? 'Reloaded with brief downtime' : 'Zero-downtime reload complete',
        message: `${appDisplayTitle(app)} is now serving the updated configuration.`,
      });
      await onRefresh();
    } catch (err) {
      if (
        err instanceof ApiClientError &&
        err.code === 'DOWNTIME_CONFIRMATION_REQUIRED' &&
        !confirmDowntime
      ) {
        setReloadConfirmOpen(true);
      } else {
        notifications.show({
          color: 'red',
          title: 'Reload failed',
          message: err instanceof Error ? err.message : 'Unable to reload app',
        });
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeploy = async () => {
    setBusyAction('deploy');
    try {
      await api.updateAppRelease(environment.slug, app.name, {
        version: deployVersion.trim() || undefined,
        releaseSource: deploySource.trim() || undefined,
        localArchivePath: deployLocalPath.trim() || undefined,
        confirmDowntime: deployConfirmDowntime,
      });
      setDeployOpen(false);
      setDeployVersion('');
      setDeployLocalPath('');
      notifications.show({
        color: 'teal',
        title: 'Release deployed',
        message: `${appDisplayTitle(app)} updated successfully.`,
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Deployment failed',
        message: err instanceof Error ? err.message : 'Unable to deploy update',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRollback = async () => {
    setBusyAction('rollback');
    try {
      await api.rollbackApp(environment.slug, app.name, {
        targetVersion: rollbackTargetVersion.trim() || undefined,
        force: rollbackForce,
        confirmDowntime: rollbackConfirmDowntime,
      });
      setRollbackOpen(false);
      setRollbackTargetVersion('');
      notifications.show({
        color: 'teal',
        title: 'Rollback complete',
        message: `${appDisplayTitle(app)} switched to target artifact.`,
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Rollback failed',
        message: err instanceof Error ? err.message : 'Unable to rollback app',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveSettings = async () => {
    let parsedSettings: Record<string, unknown>;
    try {
      parsedSettings = JSON.parse(editSettingsJson || '{}') as Record<string, unknown>;
    } catch {
      notifications.show({
        color: 'red',
        title: 'Invalid JSON',
        message: 'Application settings must be valid JSON.',
      });
      return;
    }
    parsedSettings.supportsParallelInstances = editParallelInstances;

    setBusyAction('save-settings');
    try {
      await api.updateApp(environment.slug, app.name, {
        displayName: editDisplayName.trim() || null,
        alias: editAlias.trim() || null,
        domains: editDomains
          .split(',')
          .map((d) => d.trim())
          .filter(Boolean),
        publicStatusVisible: editPublicVisible,
        canonicalDomainOnly: editCanonicalOnly,
        kind: app.kind,
        provider: app.provider ?? null,
        settings: parsedSettings,
      });
      notifications.show({
        color: 'teal',
        title: 'Settings saved',
        message: 'Configuration updated in SQLite.',
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Save failed',
        message: err instanceof Error ? err.message : 'Unable to save settings',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddSecret = async () => {
    if (!newSecretName.trim() || !newSecretValue) {
      return;
    }
    try {
      await api.putSecret(environment.slug, newSecretName.trim(), newSecretValue);
      setNewSecretName('');
      setNewSecretValue('');
      notifications.show({
        color: 'teal',
        title: 'Secret encrypted & saved',
        message: `Stored secret in ${environment.slug}.`,
      });
      await loadScopedDetails();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Secret save failed',
        message: err instanceof Error ? err.message : 'Unable to save secret',
      });
    }
  };

  const appSecretNames: string[] = Array.isArray(app.settings?.secrets)
    ? (app.settings.secrets as unknown[]).filter((v): v is string => typeof v === 'string')
    : [];

  const toggleSecretForApp = async (secretName: string, give: boolean) => {
    const next = give
      ? Array.from(new Set([...appSecretNames, secretName]))
      : appSecretNames.filter((n) => n !== secretName);
    try {
      await api.updateApp(environment.slug, app.name, {
        displayName: app.displayName ?? null,
        alias: app.alias ?? null,
        domains: app.domains ?? [],
        publicStatusVisible: app.publicStatusVisible ?? true,
        canonicalDomainOnly: app.canonicalDomainOnly ?? false,
        kind: app.kind,
        provider: app.provider ?? null,
        settings: { ...(app.settings ?? {}), secrets: next },
      });
      notifications.show({
        color: 'teal',
        title: give ? 'Secret passed to app' : 'Secret removed from app',
        message: `${secretName} — restart or reload ${appDisplayTitle(app)} to apply.`,
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Update failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleDeleteApp = async () => {
    setBusyAction('delete-app');
    try {
      await api.deleteApp(environment.slug, app.name);
      setDeleteAppOpen(false);
      notifications.show({
        color: 'teal',
        title: 'Application deleted',
        message: `${appDisplayTitle(app)} was removed from ${envDisplayTitle(environment)}.`,
      });
      await onRefresh();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Delete failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveErrorPage = async () => {
    const code = Number(errStatusCode);
    if (!code) {
      return;
    }
    try {
      await api.putAppErrorPage(environment.slug, app.name, {
        statusCode: code,
        templateHtml: errTemplateHtml,
      });
      notifications.show({
        color: 'teal',
        title: 'Custom error page saved',
        message: `HTTP ${code} template updated for ${appDisplayTitle(app)}.`,
      });
      await loadScopedDetails();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to save error page',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleSaveAppMaintenance = async () => {
    try {
      await api.putAppMaintenance(environment.slug, app.name, {
        enabled: appMaint.enabled,
        message: appMaint.message?.trim() || null,
        allowedIps: appMaintAllowedText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      notifications.show({
        color: 'teal',
        title: 'Maintenance state updated',
        message: `${appDisplayTitle(app)} maintenance ${appMaint.enabled ? 'enabled' : 'disabled'}.`,
      });
      await onRefresh();
      await loadScopedDetails();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Maintenance update failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleCreateEnvWindow = async () => {
    // <input type="datetime-local"> yields local wall-clock time without a zone; convert to UTC.
    const startsAt = winStartsAt ? new Date(winStartsAt) : null;
    const endsAt = winEndsAt ? new Date(winEndsAt) : null;
    if (!startsAt || !endsAt || Number.isNaN(startsAt.getTime()) || Number.isNaN(endsAt.getTime())) {
      notifications.show({
        color: 'red',
        title: 'Start and end required',
        message: 'Pick both a start and an end time for the window.',
      });
      return;
    }
    if (endsAt <= startsAt) {
      notifications.show({
        color: 'red',
        title: 'Invalid window',
        message: 'The end time must be after the start time.',
      });
      return;
    }
    try {
      await api.createEnvMaintenance(environment.slug, {
        startsAt: startsAt.toISOString(),
        endsAt: endsAt.toISOString(),
        message: winReason.trim() || undefined,
        allowedIps: winAllowedIps
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setWinStartsAt('');
      setWinEndsAt('');
      setWinReason('');
      setWinAllowedIps('');
      await loadScopedDetails();
      notifications.show({
        color: 'teal',
        title: 'Scheduled maintenance window added',
        message: `Added window for ${envDisplayTitle(environment)}.`,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Window creation failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  return (
    <Stack gap="md">
      {/* Detail Header */}
      <Card withBorder p="md" className="ocean-pane-elevated">
        <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
          <Box>
            <Group gap="xs" wrap="wrap">
              <Text fw={700} size="lg">
                {appDisplayTitle(app)}
              </Text>
              {app.alias ? (
                <Badge variant="outline" size="sm" className="ocean-mono">
                  {app.alias}
                </Badge>
              ) : null}
              <Badge variant="light" color="gray" size="sm" className="ocean-mono">
                {app.name}
              </Badge>
              <Badge variant="light" size="sm">
                {app.kind}
              </Badge>
              {app.provider ? (
                <Badge variant="dot" size="sm">
                  {app.provider}
                </Badge>
              ) : null}
              {runtime ? (
                <Badge
                  color={statusBadgeColor(runtime.state)}
                  variant="filled"
                  size="sm"
                >
                  {runtime.state}
                </Badge>
              ) : (
                <Badge
                  color={app.desiredState === 'RUNNING' ? 'teal' : 'gray'}
                  variant="light"
                  size="sm"
                >
                  {app.desiredState === 'RUNNING' ? 'Enabled' : 'Disabled'}
                </Badge>
              )}
              {activeArtifact ? (
                <Badge variant="light" color="cyan" size="sm" className="ocean-mono">
                  v{activeArtifact.version}
                </Badge>
              ) : null}
              {pendingReload ? (
                <Badge color="orange" variant="filled" size="sm">
                  Pending reload
                </Badge>
              ) : null}
            </Group>
            <Text size="xs" c="dimmed" mt={4}>
              Environment: {envDisplayTitle(environment)} ({environment.slug})
              {runtime?.port ? ` · Port ${runtime.port}` : ''}
              {runtime?.pid ? ` · PID ${runtime.pid}` : ''}
            </Text>
          </Box>

          <Group gap="xs" wrap="wrap">
            {pendingReload ? (
              <Button
                size="xs"
                color="orange"
                leftSection={<RefreshCw size={14} />}
                loading={busyAction === 'reload'}
                onClick={() => handleZeroDowntimeReload(false)}
              >
                Zero-downtime reload
              </Button>
            ) : null}
            {app.kind === 'process' ? (
              <>
                <Button
                  size="xs"
                  variant="light"
                  color="teal"
                  leftSection={<Play size={14} />}
                  loading={busyAction === 'start'}
                  onClick={() => runLifecycleAction('start')}
                >
                  Start
                </Button>
                <Button
                  size="xs"
                  variant="light"
                  color="red"
                  leftSection={<Square size={14} />}
                  loading={busyAction === 'stop'}
                  onClick={() => runLifecycleAction('stop')}
                >
                  Stop
                </Button>
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<RotateCw size={14} />}
                  loading={busyAction === 'restart'}
                  onClick={() => runLifecycleAction('restart')}
                >
                  Restart
                </Button>
              </>
            ) : null}
            {app.kind !== 'database' ? (
              <>
                <Button
                  size="xs"
                  leftSection={<Upload size={14} />}
                  onClick={() => setDeployOpen(true)}
                >
                  Deploy / Update
                </Button>
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<RotateCcw size={14} />}
                  onClick={() => setRollbackOpen(true)}
                >
                  Rollback
                </Button>
              </>
            ) : null}
          </Group>
        </Group>
      </Card>

      {/* Detail Tabs */}
      <Tabs
        value={activeTab}
        onChange={(v) => setActiveTab(v ?? 'overview')}
        keepMounted={false}
      >
        <Tabs.List className="ocean-tab-scroll">
          <Tabs.Tab value="overview" leftSection={<Activity size={14} />}>
            Overview
          </Tabs.Tab>
          <Tabs.Tab value="settings" leftSection={<Wrench size={14} />}>
            Settings
          </Tabs.Tab>
          <Tabs.Tab value="security" leftSection={<Shield size={14} />}>
            Security
          </Tabs.Tab>
          <Tabs.Tab value="backups" leftSection={<Database size={14} />}>
            Backups
          </Tabs.Tab>
          <Tabs.Tab value="query" leftSection={<FileCode2 size={14} />}>
            Query
          </Tabs.Tab>
          <Tabs.Tab value="maintenance" leftSection={<AlertTriangle size={14} />}>
            Maintenance
          </Tabs.Tab>
          <Tabs.Tab value="logs" leftSection={<Terminal size={14} />}>
            Logs
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="overview" pt="md">
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Text fw={600} size="sm" mb="xs">
                Runtime & Routing Summary
              </Text>
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Kind / Provider
                  </Text>
                  <Text size="xs" className="ocean-mono">
                    {app.kind}
                    {app.provider ? ` (${app.provider})` : ''}
                  </Text>
                </Group>
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Domains
                  </Text>
                  <Text size="xs" className="ocean-mono">
                    {app.domains?.length ? app.domains.join(', ') : 'Environment default'}
                  </Text>
                </Group>
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Active Version
                  </Text>
                  <Text size="xs" className="ocean-mono">
                    {activeArtifact?.version ?? 'Not deployed from artifact store'}
                  </Text>
                </Group>
                {activeArtifact ? (
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">
                      Artifact SHA-256
                    </Text>
                    <Code>{activeArtifact.sha256.slice(0, 16)}…</Code>
                  </Group>
                ) : null}
                {runtime ? (
                  <>
                    <Group justify="space-between">
                      <Text size="xs" c="dimmed">
                        Process PID / Port
                      </Text>
                      <Text size="xs" className="ocean-mono tabular-nums">
                        PID {runtime.pid} · Port {runtime.port ?? 'n/a'}
                      </Text>
                    </Group>
                    <Group justify="space-between">
                      <Text size="xs" c="dimmed">
                        Started At
                      </Text>
                      <Text size="xs" className="ocean-mono">
                        {runtime.startedAt}
                      </Text>
                    </Group>
                  </>
                ) : null}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="settings" pt="md">
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={600} size="sm">
                  Application Configuration
                </Text>
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="Display Name"
                    value={editDisplayName}
                    onChange={(e) => setEditDisplayName(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Alias"
                    value={editAlias}
                    onChange={(e) => setEditAlias(e.currentTarget.value)}
                  />
                </Group>
                <TextInput
                  label="Custom Domains (comma-separated)"
                  value={editDomains}
                  onChange={(e) => setEditDomains(e.currentTarget.value)}
                />
                <Group gap="md" wrap="wrap">
                  <Switch
                    label="Visible on Public Status Page"
                    checked={editPublicVisible}
                    onChange={(e) => setEditPublicVisible(e.currentTarget.checked)}
                  />
                  <Switch
                    label="Enforce Canonical Domain Only"
                    checked={editCanonicalOnly}
                    onChange={(e) => setEditCanonicalOnly(e.currentTarget.checked)}
                  />
                  {app.kind === 'process' ? (
                    <Switch
                      label="Supports Zero-Downtime Blue/Green Parallel Instances"
                      checked={editParallelInstances}
                      onChange={(e) =>
                        setEditParallelInstances(e.currentTarget.checked)
                      }
                    />
                  ) : null}
                </Group>
                <Textarea
                  label="Settings JSON"
                  minRows={5}
                  autosize
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                  value={editSettingsJson}
                  onChange={(e) => setEditSettingsJson(e.currentTarget.value)}
                />
                <Group justify="space-between">
                  <Button
                    color="red"
                    variant="subtle"
                    leftSection={<Trash2 size={14} />}
                    onClick={() => setDeleteAppOpen(true)}
                  >
                    Delete application
                  </Button>
                  <Button
                    leftSection={<Save size={14} />}
                    loading={busyAction === 'save-settings'}
                    onClick={handleSaveSettings}
                  >
                    Save Settings
                  </Button>
                </Group>
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Group gap="xs">
                  <KeyRound size={16} />
                  <Text fw={600} size="sm">
                    Environment Secrets ({envDisplayTitle(environment)})
                  </Text>
                </Group>
                <Text size="xs" c="dimmed">
                  Secrets are encrypted at rest and write-only; plaintext values are never
                  returned by any API. A process app only receives the secrets switched on under
                  “Given to this app”, as environment variables with the same name.
                  {app.kind === 'process' ? ' Restart or reload the app after changing them.' : ''}
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <TextInput
                    label="Key Name"
                    placeholder="DB_PASSWORD"
                    value={newSecretName}
                    onChange={(e) => setNewSecretName(e.currentTarget.value)}
                    style={{ flex: 1, minWidth: 160 }}
                  />
                  <PasswordInput
                    label="Secret Value"
                    placeholder="Write-only secret"
                    value={newSecretValue}
                    onChange={(e) => setNewSecretValue(e.currentTarget.value)}
                    style={{ flex: 1, minWidth: 180 }}
                  />
                  <Button leftSection={<Plus size={14} />} onClick={handleAddSecret}>
                    Save Secret
                  </Button>
                </Group>
                {secrets.length > 0 ? (
                  <Table striped withTableBorder>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Key</Table.Th>
                        <Table.Th>Value</Table.Th>
                        <Table.Th>Updated</Table.Th>
                        {app.kind === 'process' ? <Table.Th>Given to this app</Table.Th> : null}
                        <Table.Th>Action</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {secrets.map((sec) => (
                        <Table.Tr key={sec.name}>
                          <Table.Td className="ocean-mono">{sec.name}</Table.Td>
                          <Table.Td className="ocean-mono">••••••••</Table.Td>
                          <Table.Td className="ocean-mono">
                            {new Date(sec.updatedAt).toLocaleString()}
                          </Table.Td>
                          {app.kind === 'process' ? (
                            <Table.Td>
                              <Switch
                                size="xs"
                                aria-label={`Give ${sec.name} to ${app.name}`}
                                checked={appSecretNames.includes(sec.name)}
                                onChange={(e) =>
                                  void toggleSecretForApp(sec.name, e.currentTarget.checked)
                                }
                              />
                            </Table.Td>
                          ) : null}
                          <Table.Td>
                            <Button
                              size="xs"
                              color="red"
                              variant="subtle"
                              leftSection={<Trash2 size={12} />}
                              onClick={() =>
                                api
                                  .deleteSecret(environment.slug, sec.name)
                                  .then(loadScopedDetails)
                              }
                            >
                              Delete
                            </Button>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                ) : (
                  <Text size="xs" c="dimmed">
                    No secrets saved for this environment yet.
                  </Text>
                )}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="security" pt="md">
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <SecurityRulesPanel
                api={api}
                rules={appRules}
                environments={[]}
                appsByEnv={{}}
                geoipLoaded={geoipLoaded}
                onChanged={loadScopedDetails}
                fixedTarget={{
                  scope: 'apps',
                  targets: [{ envSlug: environment.slug, appName: app.name }],
                }}
                title={`Rules for ${appDisplayTitle(app)}`}
                description="A rule here replaces the inherited rule of the same type for this app only. Types you don't set here keep using the inherited rules below."
              />
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="xs">
                <Text fw={600} size="sm">
                  Inherited rules
                </Text>
                <Text size="xs" c="dimmed">
                  Environment and global rules that also apply to this app. Manage them in Tools →
                  SecOps &amp; Security.
                </Text>
                {inheritedRules.length === 0 ? (
                  <Text size="xs" c="dimmed">
                    None. Only the global SecOps settings (WAF, hardening, auto-ban) apply.
                  </Text>
                ) : (
                  inheritedRules.map((r) => {
                    const overridden = appRules.some((ar) => ar.enabled && ar.kind === r.kind);
                    return (
                      <Group key={r.id} gap={6} wrap="nowrap" align="flex-start">
                        <Badge size="xs" variant="light">
                          {r.target.scope === 'global' ? 'Global' : 'Environment'}
                        </Badge>
                        <Text size="xs" fw={600}>
                          {ruleKindLabel(r.kind)}
                        </Text>
                        <Text
                          size="xs"
                          c="dimmed"
                          className="ocean-mono"
                          style={{ wordBreak: 'break-word' }}
                        >
                          {describeRuleConfig(r.kind, r.config)}
                        </Text>
                        {!r.enabled ? (
                          <Badge size="xs" color="gray">
                            disabled
                          </Badge>
                        ) : overridden ? (
                          <Badge size="xs" color="gray">
                            replaced by app rule
                          </Badge>
                        ) : null}
                      </Group>
                    );
                  })
                )}
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={600} size="sm">
                  Application Custom Error Pages
                </Text>
                <Text size="xs" c="dimmed">
                  HTML shown to browsers when the launcher answers with this status for this app
                  (API clients get JSON/XML). Placeholders: {'{{status}} {{title}} {{message}} {{requestId}} {{environment}} {{app}} {{retryAfter}}'}.
                  Without a page here the environment, then global, then built-in page is used.
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <Select
                    label="HTTP Status Code"
                    data={['400', '403', '404', '405', '413', '429', '500', '502', '503', '504']}
                    value={errStatusCode}
                    onChange={(v) => {
                      const code = v ?? '503';
                      setErrStatusCode(code);
                      const existing = appErrorPages.find((p) => String(p.statusCode) === code);
                      setErrTemplateHtml(
                        existing?.templateHtml ??
                          '<html><body><h1>{{status}} {{title}}</h1><p>{{message}}</p></body></html>',
                      );
                    }}
                    w={140}
                    allowDeselect={false}
                  />
                  <Textarea
                    label="HTML Template"
                    value={errTemplateHtml}
                    onChange={(e) => setErrTemplateHtml(e.currentTarget.value)}
                    minRows={2}
                    autosize
                    style={{ flex: 1, minWidth: 260 }}
                    styles={{
                      input: { fontFamily: 'var(--mantine-font-family-monospace)' },
                    }}
                  />
                  <Button onClick={handleSaveErrorPage}>Save Template</Button>
                </Group>
                {appErrorPages.map((p) => (
                  <Group key={`${p.scope}-${p.statusCode}`} justify="space-between">
                    <Text size="xs" className="ocean-mono">
                      HTTP {p.statusCode} ({p.templateHtml.length} bytes)
                    </Text>
                    <Button
                      size="xs"
                      color="red"
                      variant="subtle"
                      onClick={() =>
                        api
                          .deleteAppErrorPage(environment.slug, app.name, p.statusCode)
                          .then(loadScopedDetails)
                      }
                    >
                      Remove
                    </Button>
                  </Group>
                ))}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="backups" pt="md">
          {app.kind === 'database' ? (
            <BackupsTab api={api} envSlug={environment.slug} appName={app.name} />
          ) : (
            <Alert color="blue" title="Database Backups">
              Per-app scheduled and encrypted backups apply to database instances. Use Tools →
              System Backups for launcher `state.db` and backup bundles.
            </Alert>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="query" pt="md">
          {app.kind === 'database' ? (
            <QueryTab
              api={api}
              envSlug={environment.slug}
              appName={app.name}
              isNarrowViewport={isNarrowViewport}
            />
          ) : (
            <Alert color="blue" title="SQL Query Console">
              Select a managed database instance (`postgres`, `mysql`, `sqlite`, or `oracle`) to
              browse its schema tree and run SQL queries.
            </Alert>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="maintenance" pt="md">
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={600} size="sm">
                  Application Maintenance Override ({appDisplayTitle(app)})
                </Text>
                <Switch
                  label="Enable Maintenance Mode (HTTP 503 with Retry-After)"
                  checked={appMaint.enabled}
                  onChange={(e) =>
                    setAppMaint((prev) => ({
                      ...prev,
                      enabled: e.currentTarget.checked,
                    }))
                  }
                />
                <TextInput
                  label="Maintenance Message"
                  placeholder="Scheduled database upgrade in progress"
                  value={appMaint.message ?? ''}
                  onChange={(e) => {
                    const val = e.currentTarget.value;
                    setAppMaint((prev) => ({ ...prev, message: val }));
                  }}
                />
                <TextInput
                  label="Allowed Bypass CIDRs / IPs (comma-separated)"
                  placeholder="203.0.113.10/32"
                  value={appMaintAllowedText}
                  onChange={(e) => setAppMaintAllowedText(e.currentTarget.value)}
                />
                <Group justify="flex-end">
                  <Button onClick={handleSaveAppMaintenance}>
                    Save Maintenance Settings
                  </Button>
                </Group>
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={600} size="sm">
                  Environment Scheduled Maintenance Windows ({envDisplayTitle(environment)})
                </Text>
                <Text size="xs" c="dimmed">
                  While a window is active every app in this environment answers 503 (except the
                  allowed IPs).
                </Text>
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    type="datetime-local"
                    label="Starts at (your local time)"
                    value={winStartsAt}
                    onChange={(e) => setWinStartsAt(e.currentTarget.value)}
                  />
                  <TextInput
                    type="datetime-local"
                    label="Ends at (your local time)"
                    value={winEndsAt}
                    onChange={(e) => setWinEndsAt(e.currentTarget.value)}
                  />
                </Group>
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="Message shown to visitors"
                    placeholder="Scheduled upgrade, back soon"
                    value={winReason}
                    onChange={(e) => setWinReason(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Allowed CIDRs"
                    placeholder="198.51.100.0/24"
                    value={winAllowedIps}
                    onChange={(e) => setWinAllowedIps(e.currentTarget.value)}
                  />
                </Group>
                <Group justify="flex-end">
                  <Button variant="light" onClick={handleCreateEnvWindow}>
                    Schedule Window
                  </Button>
                </Group>
                {envMaintWindows.length > 0 ? (
                  <Stack gap="xs">
                    {envMaintWindows.map((w) => (
                      <Group
                        key={w.id}
                        justify="space-between"
                        p="xs"
                        style={{
                          border: '1px solid var(--mantine-color-default-border)',
                          borderRadius: 8,
                        }}
                      >
                        <Box>
                          <Text size="xs" fw={600} className="ocean-mono">
                            {new Date(w.startsAt).toLocaleString()} →{' '}
                            {new Date(w.endsAt).toLocaleString()}
                            {Date.parse(w.startsAt) <= Date.now() &&
                            Date.now() < Date.parse(w.endsAt) ? (
                              <Badge size="xs" color="orange" ml={6}>
                                active now
                              </Badge>
                            ) : null}
                          </Text>
                          <Text size="xs" c="dimmed">
                            {w.message || 'Maintenance window'}
                            {w.allowedIps?.length ? ` · Bypass: ${w.allowedIps.join(', ')}` : ''}
                          </Text>
                        </Box>
                        <Button
                          size="xs"
                          color="red"
                          variant="subtle"
                          onClick={() =>
                            api
                              .deleteEnvMaintenance(environment.slug, w.id)
                              .then(loadScopedDetails)
                          }
                        >
                          Delete
                        </Button>
                      </Group>
                    ))}
                  </Stack>
                ) : (
                  <Text size="xs" c="dimmed">
                    No scheduled maintenance windows for this environment.
                  </Text>
                )}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="logs" pt="md">
          {app.kind === 'process' ? (
            <Stack gap="sm">
              <Group justify="space-between" wrap="wrap">
                <Group gap="sm">
                  <Select
                    data={['100', '200', '500', '1000']}
                    value={logLimit}
                    onChange={(v) => setLogLimit(v ?? '200')}
                    w={110}
                    size="xs"
                    aria-label="Log line limit"
                  />
                  <Switch
                    label="Live follow (SSE)"
                    checked={logFollow}
                    onChange={(e) => setLogFollow(e.currentTarget.checked)}
                  />
                </Group>
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<RefreshCw size={14} />}
                  onClick={fetchLogTail}
                >
                  Refresh Tail
                </Button>
              </Group>
              <Card withBorder p="sm" className="ocean-pane-elevated">
                <ScrollArea h={340}>
                  <Box
                    component="pre"
                    className="ocean-mono"
                    style={{
                      margin: 0,
                      fontSize: '0.78rem',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                    }}
                  >
                    {logLines.length > 0
                      ? logLines.join('\n')
                      : 'No log output captured yet.'}
                  </Box>
                </ScrollArea>
              </Card>
            </Stack>
          ) : (
            <Alert color="blue" title="Process Logs">
              Live log streaming is available for supervised process applications.
            </Alert>
          )}
        </Tabs.Panel>
      </Tabs>

      {/* Deploy / Update Modal */}
      <Modal
        opened={deployOpen}
        onClose={() => setDeployOpen(false)}
        title={`Deploy Release — ${appDisplayTitle(app)}`}
      >
        <Stack gap="sm">
          {!supportsParallelInstances ? (
            <Alert color="orange" icon={<AlertTriangle size={16} />} title="Downtime Required">
              This app is configured with parallel instances disabled (`supportsParallelInstances:
              false`). Deploying will briefly stop traffic while swapping artifacts.
            </Alert>
          ) : (
            <Alert color="teal" title="Blue/Green Zero-Downtime Default">
              New release starts on a standby port and verifies `/readyz` before atomic cutover.
            </Alert>
          )}
          <TextInput
            label="Target Version (optional; latest if blank)"
            placeholder="1.4.0"
            value={deployVersion}
            onChange={(e) => setDeployVersion(e.currentTarget.value)}
          />
          <TextInput
            label="Release Source Name (optional)"
            placeholder="default"
            value={deploySource}
            onChange={(e) => setDeploySource(e.currentTarget.value)}
          />
          <TextInput
            label="Local Archive Path (optional override)"
            placeholder="/path/to/release.tar.gz"
            value={deployLocalPath}
            onChange={(e) => setDeployLocalPath(e.currentTarget.value)}
          />
          {!supportsParallelInstances ? (
            <Switch
              label="I understand and confirm brief downtime for this swap"
              checked={deployConfirmDowntime}
              onChange={(e) => setDeployConfirmDowntime(e.currentTarget.checked)}
            />
          ) : null}
          <Divider />
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setDeployOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busyAction === 'deploy'}
              disabled={!supportsParallelInstances && !deployConfirmDowntime}
              onClick={handleDeploy}
            >
              Deploy Release
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Rollback Modal */}
      <Modal
        opened={rollbackOpen}
        onClose={() => setRollbackOpen(false)}
        title={`Rollback Release — ${appDisplayTitle(app)}`}
      >
        <Stack gap="sm">
          <TextInput
            label="Target Version (blank rolls back to previous)"
            placeholder="1.3.0"
            value={rollbackTargetVersion}
            onChange={(e) => setRollbackTargetVersion(e.currentTarget.value)}
          />
          <Switch
            label="Force rollback across schema change"
            checked={rollbackForce}
            onChange={(e) => setRollbackForce(e.currentTarget.checked)}
          />
          {!supportsParallelInstances ? (
            <Switch
              label="Confirm brief downtime"
              checked={rollbackConfirmDowntime}
              onChange={(e) => setRollbackConfirmDowntime(e.currentTarget.checked)}
            />
          ) : null}
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setRollbackOpen(false)}>
              Cancel
            </Button>
            <Button
              color="orange"
              loading={busyAction === 'rollback'}
              onClick={handleRollback}
            >
              Execute Rollback
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Reload Downtime Confirmation Modal */}
      <Modal
        opened={deleteAppOpen}
        onClose={() => setDeleteAppOpen(false)}
        title={`Delete ${appDisplayTitle(app)}?`}
      >
        <Stack gap="sm">
          <Text size="sm">
            The app is stopped and removed from {envDisplayTitle(environment)} with its settings.
            Files on disk (data directory, logs, backups) are kept, and so are security rules and
            error pages that name this app.
          </Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setDeleteAppOpen(false)}>
              Cancel
            </Button>
            <Button
              color="red"
              loading={busyAction === 'delete-app'}
              onClick={() => void handleDeleteApp()}
            >
              Delete
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={reloadConfirmOpen}
        onClose={() => setReloadConfirmOpen(false)}
        title="Confirm Downtime Reload"
      >
        <Stack gap="sm">
          <Alert color="orange" icon={<AlertTriangle size={16} />}>
            Parallel blue/green instances are not supported by this application. Confirming
            will stop the running process briefly and restart with the updated configuration.
          </Alert>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setReloadConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              color="orange"
              loading={busyAction === 'reload'}
              onClick={() => handleZeroDowntimeReload(true)}
            >
              Confirm Downtime Reload
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
