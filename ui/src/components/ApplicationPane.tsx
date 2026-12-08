import {
  Badge,
  Box,
  Button,
  Card,
  Divider,
  Group,
  Modal,
  SegmentedControl,
  Select,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Database, Globe, Layers, Plus, Terminal, Wrench } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type {
  AppKind,
  AppMaintenance,
  AppRecord,
  AppStatusResponse,
} from '../api/types';

interface ApplicationPaneProps {
  api: LauncherApiClient;
  envSlug: string | null;
  apps: AppRecord[];
  statusesByAppId: Record<string, AppStatusResponse>;
  maintenanceByAppId: Record<string, AppMaintenance>;
  selectedAppName: string | null;
  onSelectApp: (name: string) => void;
  onRefresh: () => Promise<void>;
}

const GROUPS: ReadonlyArray<{ kind: AppKind; label: string }> = [
  { kind: 'database', label: 'Databases' },
  { kind: 'process', label: 'Processes' },
  { kind: 'static', label: 'Static Sites' },
];

export function ApplicationPane({
  api,
  envSlug,
  apps,
  statusesByAppId,
  maintenanceByAppId,
  selectedAppName,
  onSelectApp,
  onRefresh,
}: ApplicationPaneProps) {
  const [addOpen, setAddOpen] = useState(false);
  const [name, setName] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [alias, setAlias] = useState('');
  const [kind, setKind] = useState<AppKind>('process');
  const [provider, setProvider] = useState('sqlite');
  const [executable, setExecutable] = useState('');
  const [argsText, setArgsText] = useState('');
  const [workingDir, setWorkingDir] = useState('');
  const [portEnv, setPortEnv] = useState('PORT');
  const [healthPath, setHealthPath] = useState('');
  const [origin, setOrigin] = useState<'local' | 'release'>('local');
  const [releaseSource, setReleaseSource] = useState('default');
  const [component, setComponent] = useState('');
  const [sourceNames, setSourceNames] = useState<string[]>([]);
  const [supportsParallel, setSupportsParallel] = useState(true);
  const [dbUrl, setDbUrl] = useState('');
  const [dbReadOnly, setDbReadOnly] = useState(true);
  const [staticDir, setStaticDir] = useState('');
  const [spa, setSpa] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!addOpen) return;
    api
      .listReleaseSources()
      .then((list) => {
        const names = list.map((s) => s.name);
        setSourceNames(names);
        const def = list.find((s) => s.isDefault)?.name;
        if (def) setReleaseSource(def);
      })
      .catch(() => setSourceNames([]));
  }, [addOpen, api]);

  const nameError =
    name && !/^[a-z0-9][a-z0-9-]*$/.test(name.trim())
      ? 'Lowercase letters, digits and dashes only'
      : null;
  const localPathMissing =
    origin === 'local' &&
    ((kind === 'process' && !executable.trim()) || (kind === 'static' && !staticDir.trim()));

  const handleCreate = async () => {
    if (!envSlug) return;
    setSubmitting(true);
    try {
      const settings: Record<string, unknown> = {};
      if (kind === 'database') {
        settings.provider = provider;
        if (dbUrl.trim()) {
          if (provider === 'sqlite') settings.path = dbUrl.trim();
          else settings.url = dbUrl.trim();
        }
        settings.readOnly = dbReadOnly;
      } else {
        // 'none' = files already on this machine; anything else downloads releases from a source.
        settings.releaseSource = origin === 'local' ? 'none' : releaseSource || 'default';
        if (origin === 'release' && component.trim()) {
          settings.artifactComponent = component.trim();
        }
        if (kind === 'process') {
          settings.supportsParallelInstances = supportsParallel;
          if (executable.trim()) settings.executable = executable.trim();
          const args = argsText
            .split('\n')
            .map((a) => a.trim())
            .filter(Boolean);
          if (args.length) settings.args = args;
          if (workingDir.trim()) settings.workingDirectory = workingDir.trim();
          if (portEnv.trim()) settings.portEnv = portEnv.trim();
          if (healthPath.trim()) {
            settings.health = {
              type: 'http',
              path: healthPath.trim().startsWith('/') ? healthPath.trim() : `/${healthPath.trim()}`,
            };
          }
        } else {
          settings.spa = spa;
          if (origin === 'local') settings.localPath = staticDir.trim();
        }
      }

      const created = await api.createApp(envSlug, {
        name: name.trim(),
        displayName: displayName.trim() || undefined,
        alias: alias.trim() || undefined,
        kind,
        provider: kind === 'database' ? provider : undefined,
        settings,
        // New apps are enabled, so "Start environment" and launcher restarts include them.
        desiredState: 'RUNNING',
      });

      setAddOpen(false);
      setName('');
      setDisplayName('');
      setAlias('');
      setExecutable('');
      setArgsText('');
      setWorkingDir('');
      setHealthPath('');
      setComponent('');
      setDbUrl('');
      setStaticDir('');
      await onRefresh();
      onSelectApp(created.name);
      notifications.show({
        color: 'teal',
        title: 'Application created',
        message: created.displayName || created.name,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Create application failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Box
      className="ocean-pane"
      p="md"
      h="100%"
      data-testid="applications-pane"
      style={{ overflowY: 'auto' }}
    >
      <Stack gap="sm">
        <Group justify="space-between" align="center" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <Layers size={16} aria-hidden="true" />
            <Text fw={600} size="sm">
              Applications
            </Text>
            <Badge
              variant="light"
              size="sm"
              className="tabular-nums"
              data-tabular-nums="true"
            >
              {apps.length}
            </Badge>
          </Group>

          <Button
            size="compact-xs"
            leftSection={<Plus size={13} />}
            disabled={!envSlug}
            onClick={() => setAddOpen(true)}
            data-testid="add-app-button"
          >
            Add
          </Button>
        </Group>

        {!envSlug ? (
          <Text size="xs" c="dimmed" py="md" ta="center">
            Select an environment to inspect applications.
          </Text>
        ) : apps.length === 0 ? (
          <Text size="xs" c="dimmed" py="md" ta="center">
            No applications in this environment yet.
          </Text>
        ) : (
          GROUPS.map((grp) => {
            const list = apps.filter((a) => a.kind === grp.kind);
            if (list.length === 0) return null;
            return (
              <Stack key={grp.kind} gap={6}>
                <Text size="xs" tt="uppercase" fw={700} c="dimmed" px={2}>
                  {grp.label}
                </Text>
                {list.map((app) => {
                  const status = statusesByAppId[app.id];
                  const maint = maintenanceByAppId[app.id];
                  const selected = app.name === selectedAppName;
                  const stateLabel =
                    status?.runtime?.state ??
                    (app.desiredState === 'RUNNING' ? 'ENABLED' : 'DISABLED');
                  const stateColor =
                    stateLabel === 'RUNNING' || stateLabel === 'ENABLED'
                      ? 'teal'
                      : stateLabel === 'UNHEALTHY' || stateLabel === 'CRASH_LOOP'
                        ? 'red'
                        : 'gray';
                  const version = status?.activeArtifact?.version;

                  return (
                    <Card
                      key={app.id}
                      withBorder
                      p="xs"
                      data-testid={`app-item-${app.name}`}
                      style={{
                        cursor: 'pointer',
                        borderColor: selected
                          ? 'var(--ocean-accent)'
                          : 'var(--ocean-border)',
                        backgroundColor: selected
                          ? 'var(--ocean-surface-elevated)'
                          : 'transparent',
                      }}
                      onClick={() => onSelectApp(app.name)}
                    >
                      <Stack gap={4}>
                        <Group justify="space-between" wrap="nowrap" gap={4}>
                          <Group gap={6} wrap="nowrap" miw={0}>
                            {app.kind === 'database' ? (
                              <Database size={14} color="var(--ocean-accent)" />
                            ) : app.kind === 'process' ? (
                              <Terminal size={14} color="var(--ocean-accent)" />
                            ) : (
                              <Globe size={14} color="var(--ocean-accent)" />
                            )}
                            <Text fw={600} size="sm" lineClamp={1}>
                              {app.displayName || app.name}
                            </Text>
                          </Group>
                          <Group gap={4} wrap="nowrap">
                            {maint?.enabled && (
                              <Badge
                                size="xs"
                                color="amber"
                                leftSection={<Wrench size={10} />}
                              >
                                Maint
                              </Badge>
                            )}
                            {status?.pendingReload && (
                              <Badge size="xs" color="yellow" variant="filled">
                                Pending reload
                              </Badge>
                            )}
                            <Badge size="xs" color={stateColor}>
                              {stateLabel}
                            </Badge>
                          </Group>
                        </Group>

                        <Group justify="space-between" wrap="nowrap">
                          <Text size="xs" c="dimmed" className="ocean-mono" lineClamp={1}>
                            /{app.alias || app.name} ·{' '}
                            {app.provider ? `${app.kind}/${app.provider}` : app.kind}
                          </Text>
                          {version && (
                            <Badge variant="outline" size="xs" className="ocean-mono">
                              v{version}
                            </Badge>
                          )}
                        </Group>
                      </Stack>
                    </Card>
                  );
                })}
                <Divider opacity={0.35} />
              </Stack>
            );
          })
        )}
      </Stack>

      <Modal
        opened={addOpen}
        onClose={() => setAddOpen(false)}
        title={`Add Application to ${envSlug ?? ''}`}
      >
        <Stack gap="sm">
          <TextInput
            label="Internal Name"
            required
            placeholder="api"
            className="ocean-mono"
            error={nameError}
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <TextInput
            label="Display Name"
            placeholder="Core API"
            value={displayName}
            onChange={(e) => setDisplayName(e.currentTarget.value)}
          />
          <TextInput
            label="Public Path Alias"
            placeholder="v1"
            className="ocean-mono"
            value={alias}
            onChange={(e) => setAlias(e.currentTarget.value)}
          />
          <Select
            label="Application Kind"
            data={[
              { value: 'process', label: 'Process / Native Binary' },
              { value: 'static', label: 'Static / SPA Bundle' },
              { value: 'database', label: 'Database' },
            ]}
            value={kind}
            onChange={(v) => setKind((v as AppKind) ?? 'process')}
          />

          {kind === 'database' ? (
            <>
              <Select
                label="Database Provider"
                data={['sqlite', 'postgres', 'mysql', 'sqlserver', 'oracle']}
                value={provider}
                onChange={(v) => setProvider(v ?? 'sqlite')}
                allowDeselect={false}
              />
              <TextInput
                label={provider === 'sqlite' ? 'Database file path' : 'Connection URL'}
                placeholder={
                  provider === 'sqlite'
                    ? '/var/lib/app/app.db'
                    : provider === 'postgres'
                      ? 'postgres://user@host:5432/dbname'
                      : provider === 'mysql'
                        ? 'mysql://user@host:3306/dbname'
                        : provider === 'sqlserver'
                          ? 'sqlserver://host:1433;database=dbname'
                          : 'oracle://user@host:1521/service'
                }
                description={
                  provider === 'sqlite'
                    ? undefined
                    : 'Keep the password out of the URL: store it as an environment secret and reference it under Settings JSON → passwordRef.'
                }
                className="ocean-mono"
                value={dbUrl}
                onChange={(e) => setDbUrl(e.currentTarget.value)}
              />
              <Switch
                label="Read-only (the query console refuses writes)"
                checked={dbReadOnly}
                onChange={(e) => setDbReadOnly(e.currentTarget.checked)}
              />
            </>
          ) : (
            <>
              <div>
                <Text size="sm" fw={500} mb={4}>
                  Where do the files come from?
                </Text>
                <SegmentedControl
                  fullWidth
                  value={origin}
                  onChange={(v) => setOrigin(v as 'local' | 'release')}
                  data={[
                    { value: 'local', label: 'Already on this machine' },
                    { value: 'release', label: 'Download from a release source' },
                  ]}
                />
              </div>
              {origin === 'release' ? (
                <>
                  <Select
                    label="Release source"
                    description={
                      sourceNames.length === 0
                        ? 'No release sources configured yet — add one in Tools → Releases & Artifacts first.'
                        : 'Deploy a version from the app’s Deploy button after creating it.'
                    }
                    data={sourceNames.length ? sourceNames : ['default']}
                    value={releaseSource}
                    onChange={(v) => setReleaseSource(v ?? 'default')}
                    allowDeselect={false}
                  />
                  <TextInput
                    label="Component name in the source (optional)"
                    placeholder={name || 'api'}
                    className="ocean-mono"
                    value={component}
                    onChange={(e) => setComponent(e.currentTarget.value)}
                  />
                </>
              ) : null}
              {kind === 'process' ? (
                <>
                  <TextInput
                    label="Command to run"
                    required={origin === 'local'}
                    description={
                      origin === 'local'
                        ? 'Absolute path or a program on PATH, e.g. /opt/api/server or java'
                        : 'Optional when the release contains a neosco-app.json manifest'
                    }
                    placeholder={origin === 'local' ? '/opt/api/server' : 'bin/server'}
                    className="ocean-mono"
                    value={executable}
                    onChange={(e) => setExecutable(e.currentTarget.value)}
                  />
                  <Textarea
                    label="Arguments (one per line)"
                    placeholder={'-jar\napp.jar'}
                    className="ocean-mono"
                    autosize
                    minRows={2}
                    value={argsText}
                    onChange={(e) => setArgsText(e.currentTarget.value)}
                  />
                  {origin === 'local' ? (
                    <TextInput
                      label="Working directory (optional)"
                      placeholder="/opt/api"
                      className="ocean-mono"
                      value={workingDir}
                      onChange={(e) => setWorkingDir(e.currentTarget.value)}
                    />
                  ) : null}
                  <Group grow>
                    <TextInput
                      label="Port variable"
                      description="The launcher picks a free port and passes it in this variable; the app must listen on it."
                      className="ocean-mono"
                      value={portEnv}
                      onChange={(e) => setPortEnv(e.currentTarget.value)}
                    />
                    <TextInput
                      label="Health check path (optional)"
                      description="e.g. /health — otherwise the app counts as healthy while its process runs."
                      className="ocean-mono"
                      value={healthPath}
                      onChange={(e) => setHealthPath(e.currentTarget.value)}
                    />
                  </Group>
                  <Switch
                    label="Supports parallel instances (zero-downtime blue/green)"
                    checked={supportsParallel}
                    onChange={(e) => setSupportsParallel(e.currentTarget.checked)}
                  />
                </>
              ) : (
                <>
                  {origin === 'local' ? (
                    <TextInput
                      label="Folder with the site files"
                      required
                      placeholder="/var/www/site"
                      className="ocean-mono"
                      value={staticDir}
                      onChange={(e) => setStaticDir(e.currentTarget.value)}
                    />
                  ) : null}
                  <Switch
                    label="Single-page app (unknown paths serve index.html)"
                    checked={spa}
                    onChange={(e) => setSpa(e.currentTarget.checked)}
                  />
                </>
              )}
            </>
          )}

          <Group justify="flex-end" mt="xs">
            <Button variant="subtle" onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={submitting}
              disabled={!name.trim() || Boolean(nameError) || localPathMissing}
              onClick={handleCreate}
            >
              Create Application
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Box>
  );
}
