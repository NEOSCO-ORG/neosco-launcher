import {
  ActionIcon,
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
  Tooltip,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  Copy,
  FolderTree,
  Play,
  Plus,
  RotateCw,
  Settings,
  Square,
} from 'lucide-react';
import { useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type { AppRecord, EnvironmentRecord } from '../api/types';
import { EnvironmentSettingsModal } from './EnvironmentSettingsModal';

interface EnvironmentPaneProps {
  api: LauncherApiClient;
  environments: EnvironmentRecord[];
  appsByEnv: Record<string, AppRecord[]>;
  selectedEnvSlug: string | null;
  onSelectEnv: (slug: string) => void;
  onRefresh: () => Promise<void>;
}

const STANDARD_GROUPS = ['production', 'stage', 'development'] as const;

export function EnvironmentPane({
  api,
  environments,
  appsByEnv,
  selectedEnvSlug,
  onSelectEnv,
  onRefresh,
}: EnvironmentPaneProps) {
  const [addOpen, setAddOpen] = useState(false);
  const [cloneSource, setCloneSource] = useState<EnvironmentRecord | null>(null);
  const [settingsEnv, setSettingsEnv] = useState<EnvironmentRecord | null>(null);
  const [slug, setSlug] = useState('');
  const [alias, setAlias] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [group, setGroup] = useState('production');
  const [domainsCsv, setDomainsCsv] = useState('');
  const [desiredRunning, setDesiredRunning] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const [cloneTargetSlug, setCloneTargetSlug] = useState('');
  const [cloneTargetDisplay, setCloneTargetDisplay] = useState('');

  const handleCreate = async () => {
    setSubmitting(true);
    try {
      const created = await api.createEnvironment({
        slug: slug.trim(),
        alias: alias.trim() || undefined,
        displayName: displayName.trim() || undefined,
        group: group.trim() || 'production',
        domains: domainsCsv
          .split(',')
          .map((d) => d.trim())
          .filter(Boolean),
        desiredState: desiredRunning ? 'RUNNING' : 'STOPPED',
      });
      setAddOpen(false);
      setSlug('');
      setAlias('');
      setDisplayName('');
      setDomainsCsv('');
      await onRefresh();
      onSelectEnv(created.slug);
      notifications.show({
        color: 'teal',
        title: 'Environment created',
        message: created.displayName || created.slug,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Create environment failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleClone = async () => {
    if (!cloneSource) return;
    setSubmitting(true);
    try {
      await api.cloneEnvironment(cloneSource.slug, {
        targetSlug: cloneTargetSlug.trim(),
        displayName: cloneTargetDisplay.trim() || undefined,
      });
      const target = cloneTargetSlug.trim();
      setCloneSource(null);
      setCloneTargetSlug('');
      setCloneTargetDisplay('');
      await onRefresh();
      onSelectEnv(target);
      notifications.show({
        color: 'teal',
        title: 'Environment cloned',
        message: `Cloned ${cloneSource.slug} into ${target}`,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Clone failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleEnvAction = async (
    envSlug: string,
    action: 'start' | 'stop' | 'restart',
  ) => {
    try {
      const res = await api.envAction(envSlug, action);
      await onRefresh();
      const list = (v: unknown): string[] =>
        Array.isArray(v) ? v.map((x) => String(x)) : [];
      const started = list(res.startedApps ?? res.restartedApps);
      const stopped = list(res.stoppedApps);
      const errors = Array.isArray(res.errors)
        ? (res.errors as Array<{ app?: string; error?: string }>)
        : [];
      const parts: string[] = [];
      if (action === 'stop') parts.push(`Stopped ${stopped.length} app(s).`);
      else parts.push(started.length ? `Started: ${started.join(', ')}.` : 'No apps needed starting.');
      if (action !== 'stop' && started.length === 0 && errors.length === 0) {
        parts.push('Disabled apps are skipped — starting an app once enables it.');
      }
      errors.forEach((e) => parts.push(`${e.app ?? 'app'}: ${e.error ?? 'failed'}`));
      notifications.show({
        color: errors.length ? 'orange' : 'teal',
        title: `Environment ${envSlug}: ${action}${errors.length ? ' finished with errors' : ''}`,
        message: parts.join(' '),
        autoClose: errors.length ? 15_000 : 5_000,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: `Failed to ${action} environment`,
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const groupKeys = Array.from(
    new Set([
      ...STANDARD_GROUPS.filter((g) =>
        environments.some((e) => (e.group || 'production').toLowerCase() === g),
      ),
      ...environments
        .map((e) => (e.group || 'custom').toLowerCase())
        .filter((g) => !STANDARD_GROUPS.includes(g as (typeof STANDARD_GROUPS)[number])),
    ]),
  );

  return (
    <Box
      className="ocean-pane"
      p="md"
      h="100%"
      data-testid="environments-pane"
      style={{ overflowY: 'auto' }}
    >
      <Stack gap="sm">
        <Group justify="space-between" align="center" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <FolderTree size={16} aria-hidden="true" />
            <Text fw={600} size="sm">
              Environments
            </Text>
            <Badge
              variant="light"
              size="sm"
              className="tabular-nums"
              data-tabular-nums="true"
            >
              {environments.length}
            </Badge>
          </Group>

          <Button
            size="compact-xs"
            leftSection={<Plus size={13} />}
            onClick={() => setAddOpen(true)}
            data-testid="add-environment-button"
          >
            Add
          </Button>
        </Group>

        {environments.length === 0 ? (
          <Text size="xs" c="dimmed" py="md" ta="center">
            No environments yet. Create one to host databases, processes, or static SPAs.
          </Text>
        ) : (
          groupKeys.map((grp) => {
            const items = environments.filter(
              (e) => (e.group || 'production').toLowerCase() === grp,
            );
            return (
              <Stack key={grp} gap={6}>
                <Text size="xs" tt="uppercase" fw={700} c="dimmed" px={2}>
                  {grp}
                </Text>
                {items.map((env) => {
                  const apps = appsByEnv[env.slug] ?? [];
                  const activeCount = apps.filter(
                    (a) => a.desiredState === 'RUNNING',
                  ).length;
                  const selected = env.slug === selectedEnvSlug;
                  const readableTitle = env.displayName || env.slug;
                  const aliasPath = env.alias || env.slug;

                  return (
                    <Card
                      key={env.slug}
                      withBorder
                      p="xs"
                      data-testid={`env-item-${env.slug}`}
                      style={{
                        cursor: 'pointer',
                        borderColor: selected
                          ? 'var(--ocean-accent)'
                          : 'var(--ocean-border)',
                        backgroundColor: selected
                          ? 'var(--ocean-surface-elevated)'
                          : 'transparent',
                      }}
                      onClick={() => onSelectEnv(env.slug)}
                    >
                      <Stack gap={4}>
                        <Group justify="space-between" wrap="nowrap" gap={4}>
                          <Text fw={600} size="sm" lineClamp={1}>
                            {readableTitle}
                          </Text>
                          <Badge
                            size="xs"
                            color={env.desiredState === 'RUNNING' ? 'teal' : 'gray'}
                            className="tabular-nums"
                            data-tabular-nums="true"
                          >
                            {activeCount}/{apps.length}
                          </Badge>
                        </Group>
                        <Group justify="space-between" wrap="nowrap">
                          <Text size="xs" c="dimmed" className="ocean-mono" lineClamp={1}>
                            /{aliasPath} · {env.slug}
                          </Text>
                          <Group
                            gap={2}
                            wrap="nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {env.desiredState === 'STOPPED' ? (
                              <Tooltip label="Start environment">
                                <ActionIcon
                                  size="xs"
                                  variant="subtle"
                                  color="teal"
                                  aria-label={`Start ${env.slug}`}
                                  onClick={() => handleEnvAction(env.slug, 'start')}
                                >
                                  <Play size={12} />
                                </ActionIcon>
                              </Tooltip>
                            ) : (
                              <>
                                <Tooltip label="Restart environment">
                                  <ActionIcon
                                    size="xs"
                                    variant="subtle"
                                    color="ocean"
                                    aria-label={`Restart ${env.slug}`}
                                    onClick={() =>
                                      handleEnvAction(env.slug, 'restart')
                                    }
                                  >
                                    <RotateCw size={12} />
                                  </ActionIcon>
                                </Tooltip>
                                <Tooltip label="Stop environment">
                                  <ActionIcon
                                    size="xs"
                                    variant="subtle"
                                    color="orange"
                                    aria-label={`Stop ${env.slug}`}
                                    onClick={() => handleEnvAction(env.slug, 'stop')}
                                  >
                                    <Square size={12} />
                                  </ActionIcon>
                                </Tooltip>
                              </>
                            )}
                            <Tooltip label="Clone environment">
                              <ActionIcon
                                size="xs"
                                variant="subtle"
                                color="gray"
                                aria-label={`Clone ${env.slug}`}
                                onClick={() => {
                                  setCloneSource(env);
                                  setCloneTargetSlug(`${env.slug}-copy`);
                                  setCloneTargetDisplay(
                                    `${readableTitle} Copy`,
                                  );
                                }}
                              >
                                <Copy size={12} />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label="Environment settings">
                              <ActionIcon
                                size="xs"
                                variant="subtle"
                                color="gray"
                                aria-label={`Settings for ${env.slug}`}
                                onClick={() => setSettingsEnv(env)}
                              >
                                <Settings size={12} />
                              </ActionIcon>
                            </Tooltip>
                          </Group>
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
        title="Add Environment"
      >
        <Stack gap="sm">
          <TextInput
            label="Internal Slug"
            description="Stable URL-safe identifier (cannot change after creation)"
            placeholder="prod"
            className="ocean-mono"
            required
            value={slug}
            onChange={(e) => setSlug(e.currentTarget.value)}
          />
          <TextInput
            label="Display Name"
            placeholder="Production Cluster"
            value={displayName}
            onChange={(e) => setDisplayName(e.currentTarget.value)}
          />
          <TextInput
            label="Public Path Alias"
            description="Optional public route prefix (defaults to slug)"
            placeholder="api-prod"
            className="ocean-mono"
            value={alias}
            onChange={(e) => setAlias(e.currentTarget.value)}
          />
          <Select
            label="Group"
            data={['production', 'stage', 'development', 'sandbox']}
            value={group}
            onChange={(v) => setGroup(v ?? 'production')}
          />
          <TextInput
            label="Host Domains (comma-separated)"
            placeholder="app.example.com"
            className="ocean-mono"
            value={domainsCsv}
            onChange={(e) => setDomainsCsv(e.currentTarget.value)}
          />
          <Switch
            label="Enabled (start its apps now and whenever the launcher starts)"
            checked={desiredRunning}
            onChange={(e) => setDesiredRunning(e.currentTarget.checked)}
          />
          <Group justify="flex-end" mt="xs">
            <Button variant="subtle" onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={submitting}
              disabled={!slug.trim()}
              onClick={handleCreate}
            >
              Create Environment
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={cloneSource !== null}
        onClose={() => setCloneSource(null)}
        title={`Clone ${cloneSource?.slug ?? ''}`}
      >
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            Copies environment config, apps, and secret key names (without copying raw secret values).
          </Text>
          <TextInput
            label="Target Slug"
            required
            className="ocean-mono"
            value={cloneTargetSlug}
            onChange={(e) => setCloneTargetSlug(e.currentTarget.value)}
          />
          <TextInput
            label="Target Display Name"
            value={cloneTargetDisplay}
            onChange={(e) => setCloneTargetDisplay(e.currentTarget.value)}
          />
          <Group justify="flex-end">
            <Button variant="subtle" onClick={() => setCloneSource(null)}>
              Cancel
            </Button>
            <Button
              loading={submitting}
              disabled={!cloneTargetSlug.trim()}
              onClick={handleClone}
            >
              Clone
            </Button>
          </Group>
        </Stack>
      </Modal>
      <EnvironmentSettingsModal
        api={api}
        environment={settingsEnv}
        apps={settingsEnv ? (appsByEnv[settingsEnv.slug] ?? []) : []}
        onClose={() => setSettingsEnv(null)}
        onChanged={onRefresh}
      />
    </Box>
  );
}
