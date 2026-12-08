import {
  Alert,
  Button,
  Divider,
  Group,
  Modal,
  Select,
  Stack,
  Switch,
  TagsInput,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Download, Save, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type { AppRecord, EnvironmentRecord } from '../api/types';

interface EnvironmentSettingsModalProps {
  api: LauncherApiClient;
  environment: EnvironmentRecord | null;
  apps: AppRecord[];
  onClose: () => void;
  onChanged: () => Promise<void>;
}

/** Edit, export or delete one environment. */
export function EnvironmentSettingsModal({
  api,
  environment,
  apps,
  onClose,
  onChanged,
}: EnvironmentSettingsModalProps) {
  const [displayName, setDisplayName] = useState('');
  const [alias, setAlias] = useState('');
  const [group, setGroup] = useState('production');
  const [domains, setDomains] = useState<string[]>([]);
  const [defaultApp, setDefaultApp] = useState<string | null>(null);
  const [canonicalOnly, setCanonicalOnly] = useState(false);
  const [publicVisible, setPublicVisible] = useState(true);
  const [confirmSlug, setConfirmSlug] = useState('');
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    if (!environment) return;
    setDisplayName(environment.displayName ?? '');
    setAlias(environment.alias ?? '');
    setGroup(environment.group || 'production');
    setDomains(environment.domains ?? []);
    setDefaultApp(environment.defaultApp ?? null);
    setCanonicalOnly(environment.canonicalDomainOnly ?? false);
    setPublicVisible(environment.publicStatusVisible ?? true);
    setConfirmSlug('');
  }, [environment]);

  if (!environment) return null;

  const fail = (title: string, err: unknown) =>
    notifications.show({
      color: 'red',
      title,
      message: err instanceof Error ? err.message : 'Request failed',
      autoClose: 10_000,
    });

  const save = async () => {
    setBusy('save');
    try {
      // PUT replaces the whole record, so every field is sent.
      await api.updateEnvironment(environment.slug, {
        slug: environment.slug,
        displayName: displayName.trim() || null,
        alias: alias.trim() || null,
        group: group.trim() || 'production',
        domains: domains.map((d) => d.trim().toLowerCase()).filter(Boolean),
        defaultApp: defaultApp || null,
        channel: environment.channel || 'stable',
        canonicalDomainOnly: canonicalOnly,
        publicStatusVisible: publicVisible,
      });
      notifications.show({ color: 'teal', title: 'Environment saved', message: environment.slug });
      await onChanged();
      onClose();
    } catch (err) {
      fail('Save failed', err);
    } finally {
      setBusy(null);
    }
  };

  const exportEnv = async () => {
    setBusy('export');
    try {
      const name = await api.download(
        `/environments/${encodeURIComponent(environment.slug)}/export`,
        `${environment.slug}-environment.json`,
      );
      notifications.show({
        color: 'teal',
        title: 'Export downloaded',
        message: `${name} — secret values are not included.`,
      });
    } catch (err) {
      fail('Export failed', err);
    } finally {
      setBusy(null);
    }
  };

  const remove = async () => {
    setBusy('delete');
    try {
      await api.deleteEnvironment(environment.slug);
      notifications.show({
        color: 'teal',
        title: 'Environment deleted',
        message: `${environment.slug} and its ${apps.length} app(s) were removed.`,
      });
      onClose();
      await onChanged();
    } catch (err) {
      fail('Delete failed', err);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal opened onClose={onClose} title={`Environment settings — ${environment.slug}`} size="lg">
      <Stack gap="sm">
        <Group grow>
          <TextInput
            label="Display name"
            value={displayName}
            onChange={(e) => setDisplayName(e.currentTarget.value)}
          />
          <TextInput
            label="Public path alias"
            description={`Served under /${alias.trim() || environment.slug}/`}
            className="ocean-mono"
            value={alias}
            onChange={(e) => setAlias(e.currentTarget.value)}
          />
        </Group>
        <Group grow>
          <Select
            label="Group"
            data={['production', 'stage', 'development']}
            value={group}
            onChange={(v) => setGroup(v ?? 'production')}
            allowDeselect={false}
          />
          <Select
            label="Default app"
            description="Answers requests to / on this environment's domains"
            placeholder={apps.length ? 'None' : 'No apps yet'}
            data={apps.map((a) => ({ value: a.name, label: a.displayName?.trim() || a.name }))}
            value={defaultApp}
            onChange={setDefaultApp}
            clearable
          />
        </Group>
        <TagsInput
          label="Domains"
          description="Host names that route to this environment. Press Enter after each one."
          placeholder="app.example.com"
          value={domains}
          onChange={setDomains}
        />
        <Switch
          label="Redirect path access (/alias/…) to the first domain"
          checked={canonicalOnly}
          onChange={(e) => setCanonicalOnly(e.currentTarget.checked)}
        />
        <Switch
          label="Show on the public status page"
          checked={publicVisible}
          onChange={(e) => setPublicVisible(e.currentTarget.checked)}
        />
        <Group justify="space-between">
          <Button
            variant="default"
            leftSection={<Download size={14} />}
            loading={busy === 'export'}
            onClick={() => void exportEnv()}
          >
            Export JSON
          </Button>
          <Group gap="xs">
            <Button variant="subtle" onClick={onClose}>
              Cancel
            </Button>
            <Button
              leftSection={<Save size={14} />}
              loading={busy === 'save'}
              onClick={() => void save()}
            >
              Save
            </Button>
          </Group>
        </Group>

        <Divider label="Danger zone" labelPosition="left" color="red" />
        <Alert color="red" variant="light">
          <Stack gap="xs">
            <Text size="sm">
              Deleting stops and removes this environment and its {apps.length} app(s). Data
              directories, logs and backups on disk are kept. Type <b>{environment.slug}</b> to
              confirm.
            </Text>
            <Group align="flex-end">
              <TextInput
                aria-label="Confirm environment slug"
                className="ocean-mono"
                value={confirmSlug}
                onChange={(e) => setConfirmSlug(e.currentTarget.value)}
                style={{ flex: 1 }}
              />
              <Button
                color="red"
                leftSection={<Trash2 size={14} />}
                disabled={confirmSlug !== environment.slug}
                loading={busy === 'delete'}
                onClick={() => void remove()}
              >
                Delete environment
              </Button>
            </Group>
          </Stack>
        </Alert>
      </Stack>
    </Modal>
  );
}
