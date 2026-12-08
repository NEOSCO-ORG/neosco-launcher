import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Modal,
  NumberInput,
  PasswordInput,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { ArchiveRestore, HardDriveDownload, KeyRound } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type { BackupPolicy, BackupRecord } from '../api/types';

interface BackupsTabProps {
  api: LauncherApiClient;
  envSlug: string;
  appName: string;
}

export function BackupsTab({ api, envSlug, appName }: BackupsTabProps) {
  const [policy, setPolicy] = useState<BackupPolicy | null>(null);
  const [records, setRecords] = useState<BackupRecord[]>([]);
  const [cronExpr, setCronExpr] = useState('0 2 * * *');
  const [retentionCount, setRetentionCount] = useState<number>(7);
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [encryptBackups, setEncryptBackups] = useState(false);

  const [manualOpen, setManualOpen] = useState(false);
  const [manualPassword, setManualPassword] = useState('');
  const [unlockOpen, setUnlockOpen] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [restoreTarget, setRestoreTarget] = useState<BackupRecord | null>(null);
  const [restorePassword, setRestorePassword] = useState('');
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [pol, recs] = await Promise.all([
        api.getBackupPolicy(envSlug, appName),
        api.listBackups(envSlug, appName),
      ]);
      setPolicy(pol);
      setScheduleEnabled(pol.enabled);
      setCronExpr(pol.cronExpr);
      setRetentionCount(pol.retentionCount);
      setEncryptBackups(pol.encrypt);
      setRecords(recs);
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to load backups',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  }, [api, envSlug, appName]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleSavePolicy = async () => {
    setBusy(true);
    try {
      const saved = await api.putBackupPolicy(envSlug, appName, {
        enabled: scheduleEnabled,
        cronExpr,
        retentionCount,
        encrypt: encryptBackups,
      });
      setPolicy(saved);
      notifications.show({
        color: 'teal',
        title: 'Backup policy saved',
        message: `${saved.cronExpr} · retain ${saved.retentionCount}`,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Save policy failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleManualBackup = async () => {
    setBusy(true);
    try {
      await api.triggerBackup(envSlug, appName, {
        encrypt: Boolean(manualPassword.trim()) || encryptBackups,
        password: manualPassword.trim() || undefined,
      });
      setManualOpen(false);
      setManualPassword('');
      await loadData();
      notifications.show({
        color: 'teal',
        title: 'Backup completed',
        message: `Snapshot & SHA-256 sidecar written for ${appName}.`,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Backup failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async () => {
    setBusy(true);
    try {
      await api.unlockBackupKey(envSlug, appName, unlockPassword);
      setUnlockOpen(false);
      setUnlockPassword('');
      notifications.show({
        color: 'teal',
        title: 'Scheduled backup encryption unlocked',
        message:
          'Derived encryption-only key saved for future scheduled backups.',
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Unlock failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async () => {
    if (!restoreTarget) return;
    setBusy(true);
    try {
      await api.restoreBackup(envSlug, appName, {
        backupId: restoreTarget.id,
        password: restorePassword || undefined,
      });
      setRestoreTarget(null);
      setRestorePassword('');
      notifications.show({
        color: 'teal',
        title: 'Database restored',
        message: 'SHA-256 sidecar verified and restore completed.',
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Restore failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack gap="md" data-testid="backups-tab">
      <Card withBorder p="md" className="ocean-pane-elevated">
        <Stack gap="sm">
          <Group justify="space-between" wrap="wrap">
            <Text fw={600} size="sm">
              Backup Schedule & Encryption Policy
            </Text>
            <Group gap="xs">
              <Button
                size="xs"
                variant="light"
                leftSection={<KeyRound size={14} />}
                onClick={() => setUnlockOpen(true)}
              >
                Unlock Scheduled Encryption
              </Button>
              <Button
                size="xs"
                leftSection={<HardDriveDownload size={14} />}
                onClick={() => setManualOpen(true)}
              >
                Create Backup
              </Button>
            </Group>
          </Group>

          <Group grow align="flex-end" wrap="wrap">
            <Switch
              label="Enable scheduled backups"
              checked={scheduleEnabled}
              onChange={(e) => setScheduleEnabled(e.currentTarget.checked)}
            />
            <Switch
              label="AES-256-GCM encrypted"
              checked={encryptBackups}
              onChange={(e) => setEncryptBackups(e.currentTarget.checked)}
            />
            <TextInput
              label="Cron Expression"
              className="ocean-mono"
              value={cronExpr}
              onChange={(e) => setCronExpr(e.currentTarget.value)}
            />
            <NumberInput
              label="Retention Count"
              min={1}
              max={365}
              value={retentionCount}
              onChange={(v) => setRetentionCount(Number(v) || 7)}
            />
          </Group>

          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              {policy?.updatedAt
                ? `Last updated ${policy.updatedAt}`
                : 'Defaults active until saved'}
            </Text>
            <Button size="xs" loading={busy} onClick={handleSavePolicy}>
              Save Policy
            </Button>
          </Group>
        </Stack>
      </Card>

      <Table striped highlightOnHover withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Created</Table.Th>
            <Table.Th>Status</Table.Th>
            <Table.Th>Encryption</Table.Th>
            <Table.Th>Size</Table.Th>
            <Table.Th>SHA-256</Table.Th>
            <Table.Th>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {records.map((rec) => (
            <Table.Tr key={rec.id}>
              <Table.Td className="ocean-mono">{rec.createdAt}</Table.Td>
              <Table.Td>
                <Badge size="xs" color={rec.status === 'completed' ? 'teal' : 'red'}>
                  {rec.status}
                </Badge>
              </Table.Td>
              <Table.Td>
                {rec.encrypted ? (
                  <Badge size="xs" color="ocean">
                    Encrypted
                  </Badge>
                ) : (
                  <Badge size="xs" color="gray">
                    Plaintext
                  </Badge>
                )}
              </Table.Td>
              <Table.Td className="tabular-nums">{rec.sizeBytes} B</Table.Td>
              <Table.Td className="ocean-mono">
                {rec.sha256.slice(0, 14)}…
              </Table.Td>
              <Table.Td>
                <Button
                  size="compact-xs"
                  variant="light"
                  leftSection={<ArchiveRestore size={12} />}
                  onClick={() => setRestoreTarget(rec)}
                >
                  Restore
                </Button>
              </Table.Td>
            </Table.Tr>
          ))}
          {records.length === 0 && (
            <Table.Tr>
              <Table.Td colSpan={6}>
                <Text size="xs" c="dimmed" ta="center" py="sm">
                  No backups recorded for this database yet.
                </Text>
              </Table.Td>
            </Table.Tr>
          )}
        </Table.Tbody>
      </Table>

      <Modal
        opened={manualOpen}
        onClose={() => setManualOpen(false)}
        title="Trigger Manual Backup"
      >
        <Stack gap="sm">
          <PasswordInput
            label="Backup Encryption Password (optional unless policy encrypt=true)"
            value={manualPassword}
            onChange={(e) => setManualPassword(e.currentTarget.value)}
          />
          <Group justify="flex-end">
            <Button variant="subtle" onClick={() => setManualOpen(false)}>
              Cancel
            </Button>
            <Button loading={busy} onClick={handleManualBackup}>
              Run Backup
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={unlockOpen}
        onClose={() => setUnlockOpen(false)}
        title="Unlock Scheduled Backup Encryption"
      >
        <Stack gap="sm">
          <Alert color="blue" variant="light">
            Stores an encryption-only key for unattended cron backups. Restoring
            an encrypted backup still always requires typing the password.
          </Alert>
          <PasswordInput
            label="Backup Password"
            required
            value={unlockPassword}
            onChange={(e) => setUnlockPassword(e.currentTarget.value)}
          />
          <Group justify="flex-end">
            <Button variant="subtle" onClick={() => setUnlockOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy}
              disabled={!unlockPassword}
              onClick={handleUnlock}
            >
              Save Encryption Key
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={restoreTarget !== null}
        onClose={() => setRestoreTarget(null)}
        title="Restore Database Backup"
      >
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            Verifies the SHA-256 sidecar before restoring{' '}
            <span className="ocean-mono">{restoreTarget?.id}</span>.
          </Text>
          {restoreTarget?.encrypted && (
            <PasswordInput
              label="Decryption Password"
              required
              value={restorePassword}
              onChange={(e) => setRestorePassword(e.currentTarget.value)}
            />
          )}
          <Group justify="flex-end">
            <Button variant="subtle" onClick={() => setRestoreTarget(null)}>
              Cancel
            </Button>
            <Button
              color="orange"
              loading={busy}
              disabled={Boolean(restoreTarget?.encrypted && !restorePassword)}
              onClick={handleRestore}
            >
              Verify & Restore
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
