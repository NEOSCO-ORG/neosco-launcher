import {
  Badge,
  Box,
  Button,
  Card,
  Divider,
  Group,
  Modal,
  Select,
  Stack,
  Switch,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Database, Globe, Layers, Plus, Terminal, Wrench } from 'lucide-react';
import { useState } from 'react';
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
  const [releaseSource, setReleaseSource] = useState('default');
  const [supportsParallel, setSupportsParallel] = useState(true);
  const [dbUrl, setDbUrl] = useState('');
  const [staticDir, setStaticDir] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleCreate = async () => {
    if (!envSlug) return;
    setSubmitting(true);
    try {
      const settings: Record<string, unknown> = {};
      if (kind === 'database') {
        settings.provider = provider;
        if (dbUrl.trim()) settings.url = dbUrl.trim();
        settings.readOnly = true;
      } else if (kind === 'process') {
        settings.releaseSource = releaseSource;
        settings.supportsParallelInstances = supportsParallel;
        if (executable.trim()) settings.executable = executable.trim();
      } else {
        settings.releaseSource = releaseSource;
        if (staticDir.trim()) settings.staticDir = staticDir.trim();
      }

      const created = await api.createApp(envSlug, {
        name: name.trim(),
        displayName: displayName.trim() || undefined,
        alias: alias.trim() || undefined,
        kind,
        provider: kind === 'database' ? provider : undefined,
        settings,
      });

      setAddOpen(false);
      setName('');
      setDisplayName('');
      setAlias('');
      setExecutable('');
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
                    (app.kind === 'process' ? app.desiredState : app.desiredState);
                  const stateColor =
                    stateLabel === 'RUNNING'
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
              />
              <TextInput
                label="Connection URL / File Path"
                placeholder="sqlite://data/app.db"
                className="ocean-mono"
                value={dbUrl}
                onChange={(e) => setDbUrl(e.currentTarget.value)}
              />
            </>
          ) : (
            <>
              <TextInput
                label="Release Source"
                description="'default', named source, or 'none' for unmanaged local paths"
                value={releaseSource}
                onChange={(e) => setReleaseSource(e.currentTarget.value)}
              />
              {kind === 'process' ? (
                <>
                  <TextInput
                    label="Executable Path (optional if provided by manifest)"
                    placeholder="bin/server"
                    className="ocean-mono"
                    value={executable}
                    onChange={(e) => setExecutable(e.currentTarget.value)}
                  />
                  <Switch
                    label="Supports parallel instances (zero-downtime blue/green)"
                    checked={supportsParallel}
                    onChange={(e) => setSupportsParallel(e.currentTarget.checked)}
                  />
                </>
              ) : (
                <TextInput
                  label="Static Directory (for releaseSource=none)"
                  placeholder="/var/www/site"
                  className="ocean-mono"
                  value={staticDir}
                  onChange={(e) => setStaticDir(e.currentTarget.value)}
                />
              )}
            </>
          )}

          <Group justify="flex-end" mt="xs">
            <Button variant="subtle" onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={submitting}
              disabled={!name.trim()}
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
