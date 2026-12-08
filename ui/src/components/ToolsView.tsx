import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  CopyButton,
  Divider,
  Group,
  Modal,
  NavLink,
  NumberInput,
  PasswordInput,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Bell,
  Copy,
  Database,
  Download,
  FileCode2,
  FolderTree,
  HardDrive,
  HeartPulse,
  KeyRound,
  Network,
  Package,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Sliders,
  Upload,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type {
  ActivityEntry,
  BanEntry,
  DoctorReport,
  EnvironmentRecord,
  ErrorPageRecord,
  FleetNodeSummary,
  FleetOverviewSnapshot,
  InstalledArtifact,
  LauncherUpdateCheck,
  ObservabilityLiveResponse,
  OracleDriverStatus,
  RelayConfig,
  RelayTokenMeta,
  ReleaseSourceSummary,
  SecurityEventRecord,
  SecurityRuleRecord,
  ToolsSection,
  TwoFactorEnrollment,
  TwoFactorStatus,
  WebhookSummary,
} from '../api/types';

interface ToolsViewProps {
  api: LauncherApiClient;
  section: ToolsSection;
  onSelectSection: (section: ToolsSection) => void;
  environments: EnvironmentRecord[];
  activeNodeId: string;
  onSwitchNode: (nodeId: string) => void;
  isNarrowViewport?: boolean;
  onRefreshWorkspace: () => Promise<void>;
}

const SECTION_ITEMS: ReadonlyArray<{
  id: ToolsSection;
  label: string;
  icon: typeof Server;
}> = [
  { id: 'fleet', label: 'Fleet & Relay', icon: Server },
  { id: 'security', label: 'SecOps & Security', icon: Shield },
  { id: 'releases', label: 'Releases & Artifacts', icon: Package },
  { id: 'environments', label: 'Environments', icon: FolderTree },
  { id: 'drivers', label: 'Database Drivers', icon: Database },
  { id: 'ports', label: 'Port Allocation', icon: Network },
  { id: 'backups', label: 'System Backups', icon: HardDrive },
  { id: 'config', label: 'Config Export/Import', icon: Sliders },
  { id: 'error-pages', label: 'Error Pages', icon: FileCode2 },
  { id: 'alerts', label: 'Alert Webhooks', icon: Bell },
  { id: 'observability', label: 'Observability & Logs', icon: HeartPulse },
  { id: 'doctor', label: 'Diagnostics (Doctor)', icon: Activity },
  { id: 'activity', label: 'Activity Audit', icon: Activity },
  { id: 'updates', label: 'Launcher Updates', icon: Download },
];

export function ToolsView({
  api,
  section,
  onSelectSection,
  environments,
  activeNodeId,
  onSwitchNode,
  isNarrowViewport,
  onRefreshWorkspace,
}: ToolsViewProps) {
  // Environments tools
  const [cloneSource, setCloneSource] = useState('');
  const [cloneTargetSlug, setCloneTargetSlug] = useState('');
  const [cloneTargetName, setCloneTargetName] = useState('');

  // Releases & Artifacts
  const [sources, setSources] = useState<ReleaseSourceSummary[]>([]);
  const [artifacts, setArtifacts] = useState<InstalledArtifact[]>([]);
  const [srcName, setSrcName] = useState('');
  const [srcUrl, setSrcUrl] = useState('');
  const [srcRepo, setSrcRepo] = useState('');
  const [srcToken, setSrcToken] = useState('');
  const [srcDefault, setSrcDefault] = useState(false);

  // Oracle Driver
  const [oracleStatus, setOracleStatus] = useState<OracleDriverStatus | null>(null);
  const [oracleUrl, setOracleUrl] = useState('');

  // Ports
  const [portMap, setPortMap] = useState<{
    blockSize: number;
    blocks: Array<Record<string, unknown>>;
  } | null>(null);
  const [checkPortNum, setCheckPortNum] = useState<number>(41000);
  const [portCheckResult, setPortCheckResult] = useState<string | null>(null);

  // System Backup / Config
  const [bundlePassphrase, setBundlePassphrase] = useState('');
  const [configSnapshotText, setConfigSnapshotText] = useState('');

  // SecOps & Security + 2FA
  const [secConfig, setSecConfig] = useState<Record<string, unknown> | null>(null);
  const [trustedProxiesText, setTrustedProxiesText] = useState('');
  const [alwaysAllowText, setAlwaysAllowText] = useState('');
  const [requireTrustedProxy, setRequireTrustedProxy] = useState(false);
  const [wafMode, setWafMode] = useState('block');
  const [stageOrder, setStageOrder] = useState<string[]>([
    'geoip',
    'ip_rules',
    'rate_limit',
    'maintenance',
    'path_deny',
    'hardening_waf',
  ]);
  const [crowdsecEnabled, setCrowdsecEnabled] = useState(false);
  const [crowdsecUrl, setCrowdsecUrl] = useState('');
  const [crowdsecApiKey, setCrowdsecApiKey] = useState('');
  const [rules, setRules] = useState<SecurityRuleRecord[]>([]);
  const [newRuleScope, setNewRuleScope] = useState<'global' | 'environments' | 'apps'>('global');
  const [newRuleEnvsText, setNewRuleEnvsText] = useState('');
  const [newRuleKind, setNewRuleKind] = useState('rate_limit');
  const [newRuleConfigText, setNewRuleConfigText] = useState(
    '{"requestsPerWindow":120,"windowSeconds":60,"burst":20}',
  );
  const [bans, setBans] = useState<BanEntry[]>([]);
  const [banCidr, setBanCidr] = useState('');
  const [banReason, setBanReason] = useState('');
  const [secEvents, setSecEvents] = useState<SecurityEventRecord[]>([]);
  const [secStreamLive, setSecStreamLive] = useState(false);
  const [twoFactorStatus, setTwoFactorStatus] = useState<TwoFactorStatus | null>(null);
  const [twoFactorEnroll, setTwoFactorEnroll] = useState<TwoFactorEnrollment | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');

  // Error pages
  const [globalErrorPages, setGlobalErrorPages] = useState<ErrorPageRecord[]>([]);
  const [globalErrCode, setGlobalErrCode] = useState('503');
  const [globalErrHtml, setGlobalErrHtml] = useState(
    '<html><body><h1>503 Maintenance</h1></body></html>',
  );

  // Alerts
  const [webhooks, setWebhooks] = useState<WebhookSummary[]>([]);
  const [whName, setWhName] = useState('');
  const [whKind, setWhKind] = useState<'slack' | 'discord' | 'teams' | 'generic_json'>('slack');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState('app.crash_loop,backup.failed,secops.auto_ban');

  // Fleet & Relay
  const [fleetNodes, setFleetNodes] = useState<FleetNodeSummary[]>([]);
  const [fleetOverview, setFleetOverview] = useState<FleetOverviewSnapshot | null>(null);
  const [selectedFleetNodeIds, setSelectedFleetNodeIds] = useState<string[]>([]);
  const [addNodeOpen, setAddNodeOpen] = useState(false);
  const [nodeDisplayName, setNodeDisplayName] = useState('');
  const [nodeGroup, setNodeGroup] = useState('');
  const [nodeTags, setNodeTags] = useState('');
  const [nodeUrl, setNodeUrl] = useState('');
  const [nodeToken, setNodeToken] = useState('');
  const [nodeCaPem, setNodeCaPem] = useState('');
  const [nodeAllowHttp, setNodeAllowHttp] = useState(false);
  const [relayConfig, setRelayConfig] = useState<RelayConfig>({
    relayEnabled: false,
    relayIpAllowlist: [],
  });
  const [relayAllowlistText, setRelayAllowlistText] = useState('');
  const [relayMeta, setRelayMeta] = useState<RelayTokenMeta | null>(null);
  const [revealedRelayToken, setRevealedRelayToken] = useState<string | null>(null);

  // Doctor, Activity, Observability, Updates
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [activity, setActivity] = useState<ActivityEntry[]>([]);
  const [obsLive, setObsLive] = useState<ObservabilityLiveResponse | null>(null);
  const [otelEnabled, setOtelEnabled] = useState(false);
  const [otelEndpoint, setOtelEndpoint] = useState('');
  const [otelProtocol, setOtelProtocol] = useState<'http' | 'grpc'>('http');
  const [otelHeadersJson, setOtelHeadersJson] = useState('');
  const [logLevel, setLogLevel] = useState('info');
  const [updateCheck, setUpdateCheck] = useState<LauncherUpdateCheck | null>(null);
  const [updateManifestUrl, setUpdateManifestUrl] = useState('');

  const loadSectionData = useCallback(async () => {
    try {
      if (section === 'releases') {
        const [s, a] = await Promise.all([
          api.listReleaseSources(),
          api.listArtifacts(),
        ]);
        setSources(s);
        setArtifacts(a);
      } else if (section === 'drivers') {
        const res = await api.getDrivers();
        setOracleStatus(res.oracle);
      } else if (section === 'ports') {
        setPortMap(await api.listPorts());
      } else if (section === 'security') {
        const [cfg, rList, bList, evs, tf] = await Promise.all([
          api.getSecurityConfig(),
          api.listSecurityRules(),
          api.listBans(),
          api.listSecurityEvents(100),
          api.get2faStatus(),
        ]);
        setSecConfig(cfg);
        setTrustedProxiesText(
          Array.isArray(cfg.trustedProxies) ? (cfg.trustedProxies as string[]).join(', ') : '',
        );
        setAlwaysAllowText(
          Array.isArray(cfg.alwaysAllowCidrs)
            ? (cfg.alwaysAllowCidrs as string[]).join(', ')
            : '',
        );
        setRequireTrustedProxy(Boolean(cfg.requireTrustedProxy));
        setWafMode(typeof cfg.wafMode === 'string' ? cfg.wafMode : 'block');
        if (Array.isArray(cfg.stageOrder)) {
          setStageOrder(cfg.stageOrder as string[]);
        }
        const cs = (cfg.crowdsec as Record<string, unknown> | undefined) ?? {};
        setCrowdsecEnabled(Boolean(cs.enabled));
        setCrowdsecUrl(typeof cs.lapiUrl === 'string' ? cs.lapiUrl : '');
        setRules(rList);
        setBans(bList);
        setSecEvents(evs.events ?? []);
        setTwoFactorStatus(tf);
      } else if (section === 'error-pages') {
        setGlobalErrorPages(await api.listGlobalErrorPages());
      } else if (section === 'alerts') {
        setWebhooks(await api.listWebhooks());
      } else if (section === 'fleet') {
        const [nodes, overview, rCfg, rMeta] = await Promise.all([
          api.listFleetNodes(),
          api.getFleetOverview(true),
          api.getRelayConfig(),
          api.getRelayTokenMeta(),
        ]);
        setFleetNodes(nodes);
        setFleetOverview(overview);
        setRelayConfig(rCfg);
        setRelayAllowlistText((rCfg.relayIpAllowlist ?? []).join(', '));
        setRelayMeta(rMeta);
      } else if (section === 'doctor') {
        setDoctor(await api.getDoctor());
      } else if (section === 'activity') {
        const res = await api.listActivity(100);
        setActivity(res.entries ?? []);
      } else if (section === 'observability') {
        const [obs, live, lvl] = await Promise.all([
          api.getObservability(),
          api.getObservabilityLive(),
          api.getLogLevel(),
        ]);
        const otel = (obs.otel as Record<string, unknown> | undefined) ?? {};
        setOtelEnabled(Boolean(otel.enabled));
        setOtelEndpoint(typeof otel.endpoint === 'string' ? otel.endpoint : '');
        setOtelProtocol(otel.protocol === 'grpc' ? 'grpc' : 'http');
        setObsLive(live);
        setLogLevel(lvl.level ?? 'info');
      } else if (section === 'updates') {
        setUpdateCheck(await api.checkLauncherUpdate());
      }
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Tools load failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  }, [api, section]);

  useEffect(() => {
    void loadSectionData();
  }, [loadSectionData]);

  // Live security events SSE stream
  useEffect(() => {
    if (!secStreamLive || section !== 'security') {
      return;
    }
    const es = api.openEventSource('/security/events?stream=true&tail=20');
    const onSecEvent = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as SecurityEventRecord;
        setSecEvents((prev) => [parsed, ...prev.slice(0, 199)]);
      } catch {
        // ignore malformed chunk
      }
    };
    es.addEventListener('security_event', onSecEvent as EventListener);
    return () => {
      es.removeEventListener('security_event', onSecEvent as EventListener);
      es.close();
    };
  }, [api, secStreamLive, section]);

  const moveStage = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= stageOrder.length) {
      return;
    }
    const copy = [...stageOrder];
    const tmp = copy[idx];
    const swapVal = copy[target];
    if (tmp !== undefined && swapVal !== undefined) {
      copy[idx] = swapVal;
      copy[target] = tmp;
    }
    setStageOrder(copy);
  };

  const handleSaveGlobalSecOps = async () => {
    const nextCfg: Record<string, unknown> = {
      ...(secConfig ?? {}),
      requireTrustedProxy,
      trustedProxies: trustedProxiesText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      alwaysAllowCidrs: alwaysAllowText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      wafMode,
      stageOrder,
      crowdsec: {
        ...((secConfig?.crowdsec as Record<string, unknown> | undefined) ?? {}),
        enabled: crowdsecEnabled,
        lapiUrl: crowdsecUrl.trim(),
        ...(crowdsecApiKey.trim() ? { apiKey: crowdsecApiKey.trim() } : {}),
      },
    };
    try {
      await api.putSecurityConfig(nextCfg);
      setCrowdsecApiKey('');
      notifications.show({
        color: 'teal',
        title: 'Global SecOps updated',
        message: 'Stage order, trust guards, WAF mode, and allowlists applied immediately.',
      });
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to update SecOps',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleUpsertMultiRule = async () => {
    let parsedCfg: Record<string, unknown>;
    try {
      parsedCfg = JSON.parse(newRuleConfigText) as Record<string, unknown>;
    } catch {
      notifications.show({
        color: 'red',
        title: 'Invalid JSON',
        message: 'Rule configuration must be valid JSON.',
      });
      return;
    }
    const target =
      newRuleScope === 'global'
        ? { scope: 'global' as const }
        : newRuleScope === 'environments'
          ? {
              scope: 'environments' as const,
              environments: newRuleEnvsText
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean),
            }
          : {
              scope: 'apps' as const,
              apps: newRuleEnvsText
                .split(',')
                .map((pair) => pair.trim())
                .filter(Boolean)
                .map((pair) => {
                  const [envSlug, appName] = pair.split('/');
                  return { envSlug: envSlug ?? '', appName: appName ?? '' };
                }),
            };
    try {
      await api.upsertSecurityRule({
        kind: newRuleKind,
        target,
        overrideInherited: newRuleScope !== 'global',
        enabled: true,
        config: parsedCfg,
      });
      notifications.show({
        color: 'teal',
        title: 'Security rule saved',
        message: `Applied ${newRuleKind} to ${newRuleScope}.`,
      });
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Failed to save rule',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleCreateBan = async () => {
    if (!banCidr.trim() || !banReason.trim()) {
      return;
    }
    try {
      await api.createBan({
        cidr: banCidr.trim(),
        source: 'manual',
        reason: banReason.trim(),
      });
      setBanCidr('');
      setBanReason('');
      notifications.show({
        color: 'teal',
        title: 'IP/CIDR banned',
        message: 'Unified Blocklist updated.',
      });
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Ban failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleUnban = async (id: string) => {
    try {
      await api.deleteBan(id);
      notifications.show({
        color: 'teal',
        title: 'Unbanned',
        message: 'Removed entry from Unified Blocklist.',
      });
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Unban failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleGenerateRelayToken = async () => {
    try {
      const res = await api.generateRelayToken();
      setRevealedRelayToken(res.token);
      notifications.show({
        color: 'teal',
        title: 'Relay token generated',
        message: 'Copy the token now — it will only be displayed once.',
      });
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Token generation failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleBulkFleetUpdate = async () => {
    if (selectedFleetNodeIds.length === 0) {
      return;
    }
    try {
      const res = await api.applyFleetUpdates(selectedFleetNodeIds);
      const okCount = res.results.filter((r) => r.ok).length;
      notifications.show({
        color: okCount === res.results.length ? 'teal' : 'orange',
        title: 'Fleet update triggered',
        message: `${okCount}/${res.results.length} launchers acknowledged update.`,
      });
      setSelectedFleetNodeIds([]);
      await loadSectionData();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Fleet update failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleDownloadBundle = async () => {
    if (!bundlePassphrase) {
      notifications.show({
        color: 'red',
        title: 'Passphrase required',
        message: 'Enter an encryption passphrase for the system backup bundle.',
      });
      return;
    }
    const resp = await fetch(api.url('/system/backup?bundle=true'), {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passphrase: bundlePassphrase }),
    });
    if (!resp.ok) {
      notifications.show({
        color: 'red',
        title: 'Backup bundle failed',
        message: `HTTP ${resp.status}`,
      });
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'neosco-launcher-backup-bundle.zip';
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderSection = () => {
    switch (section) {
      case 'fleet':
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Group justify="space-between" wrap="wrap">
                  <Box>
                    <Text fw={700} size="md">
                      Fleet Overview
                    </Text>
                    <Text size="xs" c="dimmed">
                      Manage linked client launchers from this DevOps hub or trigger selective
                      updates.
                    </Text>
                  </Box>
                  <Group gap="xs" wrap="wrap">
                    <Button
                      size="xs"
                      variant="default"
                      leftSection={<RefreshCw size={14} />}
                      onClick={() => loadSectionData()}
                    >
                      Refresh
                    </Button>
                    <Button
                      size="xs"
                      disabled={selectedFleetNodeIds.length === 0}
                      leftSection={<Download size={14} />}
                      onClick={handleBulkFleetUpdate}
                    >
                      Update selected launchers ({selectedFleetNodeIds.length})
                    </Button>
                    <Button
                      size="xs"
                      leftSection={<Plus size={14} />}
                      onClick={() => setAddNodeOpen(true)}
                    >
                      Link Launcher
                    </Button>
                  </Group>
                </Group>

                {(fleetOverview?.nodes?.length ?? 0) === 0 ? (
                  <Alert color="blue" title="No linked launchers yet">
                    Add a remote launcher using its public URL and Relay Token to manage multiple
                    environments from one console.
                  </Alert>
                ) : isNarrowViewport ? (
                  <Stack gap="xs">
                    {fleetOverview?.nodes.map((node) => (
                      <Card key={node.nodeId} withBorder p="sm">
                        <Stack gap={6}>
                          <Group justify="space-between">
                            <Checkbox
                              checked={selectedFleetNodeIds.includes(node.nodeId)}
                              onChange={(e) => {
                                const checked = e.currentTarget.checked;
                                setSelectedFleetNodeIds((prev) =>
                                  checked
                                    ? [...prev, node.nodeId]
                                    : prev.filter((id) => id !== node.nodeId),
                                );
                              }}
                              label={node.displayName}
                            />
                            <Badge color={node.online ? 'teal' : 'red'}>
                              {node.online ? 'Online' : 'Offline'}
                            </Badge>
                          </Group>
                          <Text size="xs" className="ocean-mono">
                            {node.url} · v{node.launcherVersion ?? '?'}
                            {node.availableUpdate ? ` → v${node.availableUpdate}` : ''}
                          </Text>
                          <Group justify="space-between">
                            <Text size="xs" c="dimmed">
                              Running: {node.runningApps} · Bans: {node.activeBans}
                            </Text>
                            <Button
                              size="xs"
                              variant={activeNodeId === node.nodeId ? 'filled' : 'light'}
                              onClick={() => onSwitchNode(node.nodeId)}
                            >
                              {activeNodeId === node.nodeId ? 'Active' : 'Manage'}
                            </Button>
                          </Group>
                        </Stack>
                      </Card>
                    ))}
                  </Stack>
                ) : (
                  <Table striped withTableBorder>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Select</Table.Th>
                        <Table.Th>Launcher</Table.Th>
                        <Table.Th>Status</Table.Th>
                        <Table.Th>Version</Table.Th>
                        <Table.Th>Apps</Table.Th>
                        <Table.Th>Disk Free</Table.Th>
                        <Table.Th>Actions</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {fleetOverview?.nodes.map((node) => (
                        <Table.Tr key={node.nodeId}>
                          <Table.Td>
                            <Checkbox
                              aria-label={`Select ${node.displayName}`}
                              checked={selectedFleetNodeIds.includes(node.nodeId)}
                              onChange={(e) => {
                                const checked = e.currentTarget.checked;
                                setSelectedFleetNodeIds((prev) =>
                                  checked
                                    ? [...prev, node.nodeId]
                                    : prev.filter((id) => id !== node.nodeId),
                                );
                              }}
                            />
                          </Table.Td>
                          <Table.Td>
                            <Text size="sm" fw={600}>
                              {node.displayName}
                            </Text>
                            <Text size="xs" c="dimmed" className="ocean-mono">
                              {node.url}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Badge color={node.online ? 'teal' : 'red'}>
                              {node.online ? 'Online' : 'Offline'}
                            </Badge>
                          </Table.Td>
                          <Table.Td className="ocean-mono">
                            {node.launcherVersion ?? 'n/a'}
                            {node.availableUpdate ? (
                              <Badge ml={6} color="cyan" size="xs">
                                Update {node.availableUpdate}
                              </Badge>
                            ) : null}
                          </Table.Td>
                          <Table.Td className="ocean-mono tabular-nums">
                            {node.runningApps} run · {node.unhealthyApps} warn ·{' '}
                            {node.crashLoopApps} crash
                          </Table.Td>
                          <Table.Td className="ocean-mono tabular-nums">
                            {node.diskFreePercent != null
                              ? `${node.diskFreePercent.toFixed(1)}%`
                              : 'n/a'}
                          </Table.Td>
                          <Table.Td>
                            <Group gap={6}>
                              <Button
                                size="xs"
                                variant={activeNodeId === node.nodeId ? 'filled' : 'light'}
                                onClick={() => onSwitchNode(node.nodeId)}
                              >
                                {activeNodeId === node.nodeId ? 'Active' : 'Manage'}
                              </Button>
                              <Button
                                size="xs"
                                variant="default"
                                onClick={() =>
                                  api.testFleetNode(node.nodeId).then(() =>
                                    notifications.show({
                                      color: 'teal',
                                      title: 'Node reachable',
                                      message: node.displayName,
                                    }),
                                  )
                                }
                              >
                                Test
                              </Button>
                              <Button
                                size="xs"
                                color="red"
                                variant="subtle"
                                onClick={() =>
                                  api.deleteFleetNode(node.nodeId).then(loadSectionData)
                                }
                              >
                                Remove
                              </Button>
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                )}

                {fleetNodes.length > 0 ? (
                  <Text size="xs" c="dimmed">
                    Registered nodes: {fleetNodes.map((n) => n.displayName).join(', ')}
                  </Text>
                ) : null}
              </Stack>
            </Card>

            {/* Remote Relay settings for this launcher */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Remote Relay Access (Client Node Endpoint)
                </Text>
                <Text size="xs" c="dimmed">
                  Enable this on client launchers so a central DevOps launcher can proxy control
                  operations using a write-only Relay Token over HTTPS.
                </Text>
                <Switch
                  label="Enable Remote Relay API (/relay/*)"
                  checked={relayConfig.relayEnabled}
                  onChange={(e) => {
                    const checked = e.currentTarget.checked;
                    setRelayConfig((prev) => ({
                      ...prev,
                      relayEnabled: checked,
                    }));
                  }}
                />
                <TextInput
                  label="Relay IP Allowlist (CIDRs, comma-separated; blank allows all HTTPS)"
                  placeholder="203.0.113.0/24"
                  value={relayAllowlistText}
                  onChange={(e) => setRelayAllowlistText(e.currentTarget.value)}
                />
                <Group justify="space-between" wrap="wrap">
                  <Text size="xs" className="ocean-mono">
                    Relay Token Status:{' '}
                    {relayMeta?.tokenSet
                      ? `Configured (${relayMeta.createdAt ?? 'active'})`
                      : 'Not generated'}
                  </Text>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      onClick={() =>
                        api
                          .putRelayConfig({
                            relayEnabled: relayConfig.relayEnabled,
                            relayIpAllowlist: relayAllowlistText
                              .split(',')
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                          .then(() =>
                            notifications.show({
                              color: 'teal',
                              title: 'Relay config saved',
                              message: 'Remote relay settings updated.',
                            }),
                          )
                      }
                    >
                      Save Relay Config
                    </Button>
                    <Button
                      size="xs"
                      leftSection={<KeyRound size={14} />}
                      onClick={handleGenerateRelayToken}
                    >
                      {relayMeta?.tokenSet ? 'Rotate Relay Token' : 'Generate Relay Token'}
                    </Button>
                    {relayMeta?.tokenSet ? (
                      <Button
                        size="xs"
                        color="red"
                        variant="light"
                        onClick={() =>
                          api.revokeRelayToken().then(() => {
                            setRevealedRelayToken(null);
                            return loadSectionData();
                          })
                        }
                      >
                        Revoke
                      </Button>
                    ) : null}
                  </Group>
                </Group>

                {revealedRelayToken ? (
                  <Alert color="teal" title="Copy Relay Token Now (Shown Once)">
                    <Group justify="space-between" wrap="wrap">
                      <Code>{revealedRelayToken}</Code>
                      <CopyButton value={revealedRelayToken}>
                        {({ copied, copy }) => (
                          <Button
                            size="xs"
                            variant="light"
                            leftSection={<Copy size={14} />}
                            onClick={copy}
                          >
                            {copied ? 'Copied' : 'Copy Token'}
                          </Button>
                        )}
                      </CopyButton>
                    </Group>
                  </Alert>
                ) : null}
              </Stack>
            </Card>
          </Stack>
        );

      case 'security':
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Global SecOps Settings & Pipeline Order
                </Text>
                <Switch
                  label="Require Trusted Proxy (trust Forwarded headers only from trusted proxies)"
                  checked={requireTrustedProxy}
                  onChange={(e) => setRequireTrustedProxy(e.currentTarget.checked)}
                />
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="Trusted Proxy CIDRs (comma-separated)"
                    value={trustedProxiesText}
                    onChange={(e) => setTrustedProxiesText(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Global Always-Allow CIDRs (loopback & admin exempt automatically)"
                    value={alwaysAllowText}
                    onChange={(e) => setAlwaysAllowText(e.currentTarget.value)}
                  />
                </Group>
                <Group grow={!isNarrowViewport}>
                  <Select
                    label="WAF Operating Mode"
                    data={[
                      { value: 'block', label: 'Block (HTTP 403 + events)' },
                      { value: 'detect', label: 'Detect (Log only)' },
                      { value: 'off', label: 'Off' },
                    ]}
                    value={wafMode}
                    onChange={(v) => setWafMode(v ?? 'block')}
                  />
                  <TextInput
                    label="CrowdSec LAPI URL"
                    placeholder="http://127.0.0.1:8080"
                    value={crowdsecUrl}
                    onChange={(e) => setCrowdsecUrl(e.currentTarget.value)}
                  />
                  <PasswordInput
                    label="CrowdSec Bouncer API Key (write-only)"
                    placeholder="••••••••"
                    value={crowdsecApiKey}
                    onChange={(e) => setCrowdsecApiKey(e.currentTarget.value)}
                  />
                </Group>
                <Switch
                  label="Enable CrowdSec Community & Local Bouncer Pull"
                  checked={crowdsecEnabled}
                  onChange={(e) => setCrowdsecEnabled(e.currentTarget.checked)}
                />

                <Text fw={600} size="sm" mt="xs">
                  Customizable Pipeline Stage Order (after Fixed Safety Guards)
                </Text>
                <Stack gap={6}>
                  {stageOrder.map((st, idx) => (
                    <Group
                      key={st}
                      justify="space-between"
                      p="xs"
                      style={{
                        border: '1px solid var(--mantine-color-default-border)',
                        borderRadius: 6,
                      }}
                    >
                      <Text size="xs" className="ocean-mono">
                        {idx + 1}. {st}
                      </Text>
                      <Group gap={4}>
                        <Button
                          size="xs"
                          variant="default"
                          disabled={idx === 0}
                          onClick={() => moveStage(idx, -1)}
                          aria-label={`Move ${st} up`}
                        >
                          <ArrowUp size={12} />
                        </Button>
                        <Button
                          size="xs"
                          variant="default"
                          disabled={idx === stageOrder.length - 1}
                          onClick={() => moveStage(idx, 1)}
                          aria-label={`Move ${st} down`}
                        >
                          <ArrowDown size={12} />
                        </Button>
                      </Group>
                    </Group>
                  ))}
                </Stack>
                <Group justify="flex-end">
                  <Button onClick={handleSaveGlobalSecOps}>Save Global SecOps</Button>
                </Group>
              </Stack>
            </Card>

            {/* Multi-Target Security Rules */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Multi-Target Security Rules ({rules.length})
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <Select
                    label="Scope Target"
                    data={[
                      { value: 'global', label: 'Global (all envs & apps)' },
                      { value: 'environments', label: 'Multiple Environments' },
                      { value: 'apps', label: 'Multiple Apps (env/app)' },
                    ]}
                    value={newRuleScope}
                    onChange={(v) =>
                      setNewRuleScope(
                        (v as 'global' | 'environments' | 'apps') ?? 'global',
                      )
                    }
                    w={200}
                  />
                  {newRuleScope !== 'global' ? (
                    <TextInput
                      label={
                        newRuleScope === 'environments'
                          ? 'Environment Slugs (comma-separated)'
                          : 'Apps (env/app, comma-separated)'
                      }
                      placeholder={
                        newRuleScope === 'environments'
                          ? 'prod, stage'
                          : 'prod/api, stage/api'
                      }
                      value={newRuleEnvsText}
                      onChange={(e) => setNewRuleEnvsText(e.currentTarget.value)}
                      style={{ flex: 1, minWidth: 180 }}
                    />
                  ) : null}
                  <Select
                    label="Rule Kind"
                    data={[
                      'ip_rules',
                      'rate_limit',
                      'path_deny',
                      'waf',
                      'headers_cors',
                      'geoip',
                    ]}
                    value={newRuleKind}
                    onChange={(v) => setNewRuleKind(v ?? 'rate_limit')}
                    w={160}
                  />
                </Group>
                <Textarea
                  label="Config JSON"
                  value={newRuleConfigText}
                  onChange={(e) => setNewRuleConfigText(e.currentTarget.value)}
                  minRows={2}
                  autosize
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                />
                <Group justify="flex-end">
                  <Button variant="light" onClick={handleUpsertMultiRule}>
                    Save Targeted Rule
                  </Button>
                </Group>
                {rules.map((r) => (
                  <Group
                    key={r.id}
                    justify="space-between"
                    p="xs"
                    style={{
                      border: '1px solid var(--mantine-color-default-border)',
                      borderRadius: 6,
                    }}
                  >
                    <Text size="xs" className="ocean-mono">
                      [{r.target.scope}] {r.kind}: {JSON.stringify(r.config)}
                    </Text>
                    <Button
                      size="xs"
                      color="red"
                      variant="subtle"
                      onClick={() => api.deleteSecurityRule(r.id).then(loadSectionData)}
                    >
                      Delete
                    </Button>
                  </Group>
                ))}
              </Stack>
            </Card>

            {/* Unified Blocklist */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Unified Blocklist ({bans.length} active)
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <TextInput
                    label="IP or CIDR"
                    placeholder="203.0.113.50/32"
                    value={banCidr}
                    onChange={(e) => setBanCidr(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Reason"
                    placeholder="Manual block"
                    value={banReason}
                    onChange={(e) => setBanReason(e.currentTarget.value)}
                    style={{ flex: 1, minWidth: 180 }}
                  />
                  <Button color="red" variant="light" onClick={handleCreateBan}>
                    Ban CIDR
                  </Button>
                </Group>
                {bans.length > 0 ? (
                  <Table striped withTableBorder>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>CIDR</Table.Th>
                        <Table.Th>Source</Table.Th>
                        <Table.Th>Reason</Table.Th>
                        <Table.Th>Hits</Table.Th>
                        <Table.Th>Action</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {bans.map((b) => (
                        <Table.Tr key={b.id}>
                          <Table.Td className="ocean-mono">{b.cidr}</Table.Td>
                          <Table.Td>
                            <Badge size="xs">{b.source}</Badge>
                          </Table.Td>
                          <Table.Td>{b.reason}</Table.Td>
                          <Table.Td className="ocean-mono tabular-nums">{b.hits}</Table.Td>
                          <Table.Td>
                            <Button
                              size="xs"
                              color="teal"
                              variant="light"
                              onClick={() => handleUnban(b.id)}
                            >
                              Unban
                            </Button>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                ) : (
                  <Text size="xs" c="dimmed">
                    Unified Blocklist is currently empty.
                  </Text>
                )}
              </Stack>
            </Card>

            {/* Live Security Events */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Group justify="space-between" wrap="wrap">
                  <Text fw={700} size="md">
                    Security Events (2,000-event ring buffer)
                  </Text>
                  <Switch
                    label="Live SSE stream"
                    checked={secStreamLive}
                    onChange={(e) => setSecStreamLive(e.currentTarget.checked)}
                  />
                </Group>
                {secEvents.length > 0 ? (
                  <Table striped withTableBorder>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Time</Table.Th>
                        <Table.Th>IP</Table.Th>
                        <Table.Th>Stage</Table.Th>
                        <Table.Th>Action</Table.Th>
                        <Table.Th>Path</Table.Th>
                        <Table.Th>Reason</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {secEvents.slice(0, 40).map((ev) => (
                        <Table.Tr key={ev.id}>
                          <Table.Td className="ocean-mono">{ev.ts}</Table.Td>
                          <Table.Td className="ocean-mono">{ev.clientIp}</Table.Td>
                          <Table.Td>{ev.stage}</Table.Td>
                          <Table.Td>
                            <Badge color={ev.action === 'block' ? 'red' : 'yellow'}>
                              {ev.action}
                            </Badge>
                          </Table.Td>
                          <Table.Td className="ocean-mono">
                            {ev.method} {ev.path}
                          </Table.Td>
                          <Table.Td>{ev.reason}</Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                ) : (
                  <Text size="xs" c="dimmed">
                    No security events recorded in the ring buffer.
                  </Text>
                )}
              </Stack>
            </Card>

            {/* Two-Factor Authentication */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Admin Authenticator App 2FA (TOTP)
                </Text>
                <Text size="xs" c="dimmed">
                  Status: {twoFactorStatus?.enabled ? 'Enabled' : 'Disabled'} · Recovery codes
                  remaining: {twoFactorStatus?.recoveryCodesRemaining ?? 0}
                </Text>
                <Group gap="xs">
                  {!twoFactorStatus?.enabled ? (
                    <Button
                      size="xs"
                      onClick={() =>
                        api
                          .enroll2fa({ action: 'enroll' })
                          .then((res) => setTwoFactorEnroll(res as TwoFactorEnrollment))
                      }
                    >
                      Enroll TOTP 2FA
                    </Button>
                  ) : (
                    <Button
                      size="xs"
                      color="red"
                      variant="light"
                      onClick={() => api.disable2fa().then(loadSectionData)}
                    >
                      Disable 2FA
                    </Button>
                  )}
                </Group>
                {twoFactorEnroll ? (
                  <Alert color="cyan" title="Complete TOTP Enrollment">
                    <Stack gap="xs">
                      <Text size="xs">Secret Base32: {twoFactorEnroll.secretBase32}</Text>
                      <Code>{twoFactorEnroll.otpauthUri}</Code>
                      <Text size="xs">
                        Recovery codes (store offline): {twoFactorEnroll.recoveryCodes.join(', ')}
                      </Text>
                      <Group align="flex-end">
                        <TextInput
                          label="Enter 6-digit TOTP code"
                          value={totpConfirmCode}
                          onChange={(e) => setTotpConfirmCode(e.currentTarget.value)}
                        />
                        <Button
                          onClick={() =>
                            api
                              .enroll2fa({ action: 'confirm', code: totpConfirmCode })
                              .then(() => {
                                setTwoFactorEnroll(null);
                                setTotpConfirmCode('');
                                return loadSectionData();
                              })
                          }
                        >
                          Confirm Enrollment
                        </Button>
                      </Group>
                    </Stack>
                  </Alert>
                ) : null}
              </Stack>
            </Card>
          </Stack>
        );

      case 'releases':
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Artifact Keeper Release Sources
                </Text>
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="Source Name"
                    placeholder="default"
                    value={srcName}
                    onChange={(e) => setSrcName(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Base URL"
                    placeholder="https://artifacts.example.com"
                    value={srcUrl}
                    onChange={(e) => setSrcUrl(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Repository"
                    placeholder="releases"
                    value={srcRepo}
                    onChange={(e) => setSrcRepo(e.currentTarget.value)}
                  />
                </Group>
                <Group align="flex-end" wrap="wrap">
                  <PasswordInput
                    label="Read-Only Token (write-only)"
                    value={srcToken}
                    onChange={(e) => setSrcToken(e.currentTarget.value)}
                    style={{ flex: 1, minWidth: 200 }}
                  />
                  <Switch
                    label="Set as Default"
                    checked={srcDefault}
                    onChange={(e) => setSrcDefault(e.currentTarget.checked)}
                  />
                  <Button
                    onClick={() =>
                      api
                        .upsertReleaseSource(srcName.trim(), {
                          url: srcUrl.trim(),
                          repository: srcRepo.trim() || undefined,
                          token: srcToken || undefined,
                          isDefault: srcDefault,
                        })
                        .then(() => {
                          setSrcName('');
                          setSrcUrl('');
                          setSrcRepo('');
                          setSrcToken('');
                          return loadSectionData();
                        })
                    }
                  >
                    Save Source
                  </Button>
                </Group>
                {sources.map((s) => (
                  <Group key={s.name} justify="space-between">
                    <Box>
                      <Group gap="xs">
                        <Text fw={600} size="sm">
                          {s.name}
                        </Text>
                        {s.isDefault ? <Badge size="xs">Default</Badge> : null}
                        {s.hasToken ? (
                          <Badge size="xs" color="teal">
                            Token Stored
                          </Badge>
                        ) : null}
                      </Group>
                      <Text size="xs" className="ocean-mono">
                        {s.url} {s.repository ? `(${s.repository})` : ''}
                      </Text>
                    </Box>
                    <Group gap="xs">
                      <Button
                        size="xs"
                        variant="default"
                        onClick={() =>
                          api.testReleaseSource(s.name).then(() =>
                            notifications.show({
                              color: 'teal',
                              title: 'Source test succeeded',
                              message: s.name,
                            }),
                          )
                        }
                      >
                        Test
                      </Button>
                      <Button
                        size="xs"
                        color="red"
                        variant="subtle"
                        onClick={() => api.deleteReleaseSource(s.name).then(loadSectionData)}
                      >
                        Remove
                      </Button>
                    </Group>
                  </Group>
                ))}
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Text fw={700} size="md" mb="sm">
                Installed Artifacts ({artifacts.length})
              </Text>
              {artifacts.length > 0 ? (
                <Table striped withTableBorder>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Version</Table.Th>
                      <Table.Th>Component</Table.Th>
                      <Table.Th>SHA-256</Table.Th>
                      <Table.Th>Status</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {artifacts.map((art) => (
                      <Table.Tr key={art.id}>
                        <Table.Td className="ocean-mono">{art.version}</Table.Td>
                        <Table.Td className="ocean-mono">{art.artifactComponent}</Table.Td>
                        <Table.Td className="ocean-mono">{art.sha256.slice(0, 16)}…</Table.Td>
                        <Table.Td>
                          <Badge color={art.active ? 'teal' : 'gray'}>
                            {art.active ? 'Active' : 'Previous'}
                          </Badge>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              ) : (
                <Text size="xs" c="dimmed">
                  No artifacts installed yet.
                </Text>
              )}
            </Card>
          </Stack>
        );

      case 'environments':
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Clone Environment
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <Select
                    label="Source Environment"
                    data={environments.map((e) => ({
                      value: e.slug,
                      label: `${e.displayName?.trim() || e.slug} (${e.slug})`,
                    }))}
                    value={cloneSource}
                    onChange={(v) => setCloneSource(v ?? '')}
                  />
                  <TextInput
                    label="Target Slug"
                    placeholder="stage-copy"
                    value={cloneTargetSlug}
                    onChange={(e) => setCloneTargetSlug(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Target Display Name"
                    placeholder="Staging Copy"
                    value={cloneTargetName}
                    onChange={(e) => setCloneTargetName(e.currentTarget.value)}
                  />
                  <Button
                    onClick={() => {
                      if (!cloneSource || !cloneTargetSlug.trim()) {
                        return;
                      }
                      void api
                        .cloneEnvironment(cloneSource, {
                          targetSlug: cloneTargetSlug.trim(),
                          displayName: cloneTargetName.trim() || undefined,
                        })
                        .then(async () => {
                          setCloneTargetSlug('');
                          setCloneTargetName('');
                          await onRefreshWorkspace();
                          notifications.show({
                            color: 'teal',
                            title: 'Environment cloned',
                            message: 'Apps, settings, and rules duplicated safely.',
                          });
                        });
                    }}
                  >
                    Clone Environment
                  </Button>
                </Group>
              </Stack>
            </Card>
          </Stack>
        );

      case 'drivers':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Oracle Instant Client Driver Status
              </Text>
              {oracleStatus ? (
                <>
                  <Group gap="xs">
                    <Badge color={oracleStatus.installed ? 'teal' : 'orange'}>
                      {oracleStatus.installed ? 'Installed' : 'Not Installed'}
                    </Badge>
                    <Text size="xs" className="ocean-mono">
                      Platform: {oracleStatus.platform}
                    </Text>
                  </Group>
                  <Text size="xs" className="ocean-mono">
                    Driver Directory: {oracleStatus.driverDir}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {oracleStatus.message}
                  </Text>
                  <Group align="flex-end" wrap="wrap">
                    <TextInput
                      label="Override Download URL (optional)"
                      placeholder="https://download.oracle.com/..."
                      value={oracleUrl}
                      onChange={(e) => setOracleUrl(e.currentTarget.value)}
                      style={{ flex: 1, minWidth: 240 }}
                    />
                    <Button
                      leftSection={<Download size={14} />}
                      onClick={() =>
                        api
                          .downloadOracleDriver(oracleUrl.trim() || undefined)
                          .then((res) => {
                            setOracleStatus(res);
                            notifications.show({
                              color: 'teal',
                              title: 'Oracle driver check complete',
                              message: res.message,
                            });
                          })
                      }
                    >
                      Install / Verify Oracle Driver
                    </Button>
                  </Group>
                </>
              ) : (
                <Text size="xs" c="dimmed">
                  Loading driver telemetry…
                </Text>
              )}
            </Stack>
          </Card>
        );

      case 'ports':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Port Allocation Map (Block Size: {portMap?.blockSize ?? 100})
              </Text>
              <Group align="flex-end">
                <NumberInput
                  label="Check Port Availability"
                  value={checkPortNum}
                  onChange={(v) => setCheckPortNum(Number(v) || 41000)}
                  min={1}
                  max={65535}
                />
                <Button
                  variant="light"
                  onClick={() =>
                    api.checkPort(checkPortNum).then((res) =>
                      setPortCheckResult(
                        `Port ${res.port}: ${res.available ? 'Available' : 'In Use'}`,
                      ),
                    )
                  }
                >
                  Check Port
                </Button>
                {portCheckResult ? (
                  <Badge color="cyan">{portCheckResult}</Badge>
                ) : null}
              </Group>
              <Code block>{JSON.stringify(portMap?.blocks ?? [], null, 2)}</Code>
            </Stack>
          </Card>
        );

      case 'backups':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                System Backups (`state.db` & Encrypted Bundle)
              </Text>
              <Group wrap="wrap">
                <Button
                  component="a"
                  href={api.url('/system/backup')}
                  target="_blank"
                  rel="noreferrer"
                  leftSection={<Download size={14} />}
                  variant="light"
                >
                  Download SQLite state.db
                </Button>
              </Group>
              <Divider />
              <Group align="flex-end" wrap="wrap">
                <PasswordInput
                  label="Bundle Encryption Passphrase"
                  value={bundlePassphrase}
                  onChange={(e) => setBundlePassphrase(e.currentTarget.value)}
                  style={{ flex: 1, minWidth: 220 }}
                />
                <Button leftSection={<Download size={14} />} onClick={handleDownloadBundle}>
                  Export Encrypted Backup Bundle (.zip)
                </Button>
              </Group>
            </Stack>
          </Card>
        );

      case 'config':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Configuration Export & Import
              </Text>
              <Group gap="xs">
                <Button
                  leftSection={<Download size={14} />}
                  variant="light"
                  onClick={() =>
                    api
                      .exportSystemConfig()
                      .then((snap) => setConfigSnapshotText(JSON.stringify(snap, null, 2)))
                  }
                >
                  Load Export Snapshot
                </Button>
                <Button
                  leftSection={<Upload size={14} />}
                  onClick={() => {
                    try {
                      const parsed = JSON.parse(configSnapshotText) as Record<
                        string,
                        unknown
                      >;
                      void api.importSystemConfig(parsed).then(async () => {
                        await onRefreshWorkspace();
                        notifications.show({
                          color: 'teal',
                          title: 'Configuration imported',
                          message: 'Launcher state updated from snapshot.',
                        });
                      });
                    } catch {
                      notifications.show({
                        color: 'red',
                        title: 'Invalid snapshot JSON',
                        message: 'Provide a valid JSON snapshot.',
                      });
                    }
                  }}
                >
                  Import Snapshot
                </Button>
              </Group>
              <Textarea
                label="Redacted Configuration Snapshot JSON"
                minRows={10}
                autosize
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                value={configSnapshotText}
                onChange={(e) => setConfigSnapshotText(e.currentTarget.value)}
              />
            </Stack>
          </Card>
        );

      case 'error-pages':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Global Custom Error Pages
              </Text>
              <Group align="flex-end" wrap="wrap">
                <Select
                  label="HTTP Status Code"
                  data={['403', '404', '429', '502', '503']}
                  value={globalErrCode}
                  onChange={(v) => setGlobalErrCode(v ?? '503')}
                  w={140}
                />
                <Textarea
                  label="HTML Template"
                  value={globalErrHtml}
                  onChange={(e) => setGlobalErrHtml(e.currentTarget.value)}
                  minRows={3}
                  autosize
                  style={{ flex: 1, minWidth: 260 }}
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                />
                <Button
                  onClick={() =>
                    api
                      .putGlobalErrorPage({
                        statusCode: Number(globalErrCode),
                        templateHtml: globalErrHtml,
                      })
                      .then(loadSectionData)
                  }
                >
                  Save Global Template
                </Button>
              </Group>
              {globalErrorPages.map((p) => (
                <Group key={p.statusCode} justify="space-between">
                  <Text size="xs" className="ocean-mono">
                    HTTP {p.statusCode} ({p.templateHtml.length} bytes)
                  </Text>
                  <Button
                    size="xs"
                    color="red"
                    variant="subtle"
                    onClick={() =>
                      api.deleteGlobalErrorPage(p.statusCode).then(loadSectionData)
                    }
                  >
                    Remove
                  </Button>
                </Group>
              ))}
            </Stack>
          </Card>
        );

      case 'alerts':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Alert Webhooks ({webhooks.length})
              </Text>
              <Group grow={!isNarrowViewport}>
                <TextInput
                  label="Webhook Name"
                  placeholder="ops-slack"
                  value={whName}
                  onChange={(e) => setWhName(e.currentTarget.value)}
                />
                <Select
                  label="Format"
                  data={['slack', 'discord', 'teams', 'generic_json']}
                  value={whKind}
                  onChange={(v) =>
                    setWhKind(
                      (v as 'slack' | 'discord' | 'teams' | 'generic_json') ?? 'slack',
                    )
                  }
                />
              </Group>
              <Group grow={!isNarrowViewport}>
                <TextInput
                  label="Webhook URL (write-only)"
                  placeholder="https://hooks.example.com/..."
                  value={whUrl}
                  onChange={(e) => setWhUrl(e.currentTarget.value)}
                />
                <PasswordInput
                  label="Signing Secret (optional, write-only)"
                  value={whSecret}
                  onChange={(e) => setWhSecret(e.currentTarget.value)}
                />
              </Group>
              <TextInput
                label="Subscribed Events (comma-separated)"
                value={whEvents}
                onChange={(e) => setWhEvents(e.currentTarget.value)}
              />
              <Group justify="flex-end">
                <Button
                  onClick={() => {
                    if (!whName.trim() || !whUrl.trim()) {
                      return;
                    }
                    void api
                      .putWebhook(whName.trim(), {
                        kind: whKind,
                        url: whUrl.trim(),
                        signingSecret: whSecret || undefined,
                        events: whEvents
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean),
                        enabled: true,
                      })
                      .then(() => {
                        setWhName('');
                        setWhUrl('');
                        setWhSecret('');
                        return loadSectionData();
                      });
                  }}
                >
                  Save Webhook
                </Button>
              </Group>
              {webhooks.map((w) => (
                <Group key={w.name} justify="space-between">
                  <Box>
                    <Text size="sm" fw={600}>
                      {w.name} ({w.kind})
                    </Text>
                    <Text size="xs" c="dimmed" className="ocean-mono">
                      {w.events.join(', ')}
                    </Text>
                  </Box>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      onClick={() =>
                        api.testWebhook(w.name).then(() =>
                          notifications.show({
                            color: 'teal',
                            title: 'Test alert sent',
                            message: w.name,
                          }),
                        )
                      }
                    >
                      Test
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="subtle"
                      onClick={() => api.deleteWebhook(w.name).then(loadSectionData)}
                    >
                      Delete
                    </Button>
                  </Group>
                </Group>
              ))}
            </Stack>
          </Card>
        );

      case 'observability':
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Launcher Health Live Snapshot
                </Text>
                {obsLive ? (
                  <Group gap="md" wrap="wrap">
                    <Badge size="lg" variant="light">
                      In-flight: {obsLive.snapshot.activeInFlight}
                    </Badge>
                    <Badge size="lg" variant="light" color="teal">
                      Requests: {obsLive.snapshot.requestsTotal}
                    </Badge>
                    <Badge size="lg" variant="light" color="red">
                      Errors: {obsLive.snapshot.errorsTotal}
                    </Badge>
                    <Badge size="lg" variant="light" color="cyan">
                      Disk Free: {obsLive.snapshot.diskFreePercent.toFixed(1)}%
                    </Badge>
                    <Button
                      size="xs"
                      component="a"
                      href={obsLive.prometheusUrl}
                      target="_blank"
                      rel="noreferrer"
                      variant="default"
                    >
                      Prometheus /metrics
                    </Button>
                  </Group>
                ) : null}
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  OpenTelemetry OTLP & Runtime Log Level
                </Text>
                <Switch
                  label="Enable OpenTelemetry OTLP Export (Traces, Metrics, Logs)"
                  checked={otelEnabled}
                  onChange={(e) => setOtelEnabled(e.currentTarget.checked)}
                />
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="OTLP Endpoint"
                    placeholder="https://otel.example.com:4318"
                    value={otelEndpoint}
                    onChange={(e) => setOtelEndpoint(e.currentTarget.value)}
                  />
                  <Select
                    label="Protocol"
                    data={[
                      { value: 'http', label: 'HTTP / Protobuf' },
                      { value: 'grpc', label: 'gRPC' },
                    ]}
                    value={otelProtocol}
                    onChange={(v) => setOtelProtocol(v === 'grpc' ? 'grpc' : 'http')}
                  />
                </Group>
                <TextInput
                  label="OTLP Headers JSON (write-only; leave blank to keep stored)"
                  placeholder='{"Authorization":"Bearer ..."}'
                  value={otelHeadersJson}
                  onChange={(e) => setOtelHeadersJson(e.currentTarget.value)}
                />
                <Group justify="space-between" align="flex-end" wrap="wrap">
                  <Group align="flex-end">
                    <Select
                      label="Runtime Log Level"
                      data={['trace', 'debug', 'info', 'warn', 'error']}
                      value={logLevel}
                      onChange={(v) => setLogLevel(v ?? 'info')}
                      w={140}
                    />
                    <Button
                      variant="default"
                      onClick={() =>
                        api.putLogLevel(logLevel).then(() =>
                          notifications.show({
                            color: 'teal',
                            title: 'Log level updated',
                            message: logLevel,
                          }),
                        )
                      }
                    >
                      Apply Level
                    </Button>
                  </Group>
                  <Button
                    onClick={() => {
                      let headers: Record<string, string> | undefined;
                      if (otelHeadersJson.trim()) {
                        try {
                          headers = JSON.parse(otelHeadersJson) as Record<string, string>;
                        } catch {
                          notifications.show({
                            color: 'red',
                            title: 'Invalid headers JSON',
                            message: 'Must be valid JSON object.',
                          });
                          return;
                        }
                      }
                      void api
                        .putObservability({
                          enabled: otelEnabled,
                          endpoint: otelEndpoint.trim(),
                          protocol: otelProtocol,
                          ...(headers ? { headers } : {}),
                        })
                        .then(() => {
                          setOtelHeadersJson('');
                          notifications.show({
                            color: 'teal',
                            title: 'OTLP settings applied',
                            message: 'Hot-reloaded OpenTelemetry pipeline.',
                          });
                        });
                    }}
                  >
                    Save OTLP Settings
                  </Button>
                </Group>
              </Stack>
            </Card>
          </Stack>
        );

      case 'doctor':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                System Diagnostics (Doctor)
              </Text>
              {doctor ? (
                <Code block>{JSON.stringify(doctor, null, 2)}</Code>
              ) : (
                <Text size="xs" c="dimmed">
                  Running diagnostics…
                </Text>
              )}
            </Stack>
          </Card>
        );

      case 'activity':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Activity Audit Log ({activity.length})
              </Text>
              {activity.length > 0 ? (
                <Table striped withTableBorder>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Time</Table.Th>
                      <Table.Th>Actor</Table.Th>
                      <Table.Th>Action</Table.Th>
                      <Table.Th>Target</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {activity.map((a) => (
                      <Table.Tr key={a.id}>
                        <Table.Td className="ocean-mono">{a.ts}</Table.Td>
                        <Table.Td className="ocean-mono">{a.actor}</Table.Td>
                        <Table.Td className="ocean-mono">{a.action}</Table.Td>
                        <Table.Td className="ocean-mono">{a.target}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              ) : (
                <Text size="xs" c="dimmed">
                  No activity entries recorded yet.
                </Text>
              )}
            </Stack>
          </Card>
        );

      case 'updates':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                Launcher Self-Update (Signed Manifest + 20s Rollback Watchdog)
              </Text>
              <Alert color="blue" icon={<AlertTriangle size={16} />}>
                Updates are never auto-installed. Signed manifest verification (`.sig` + SHA-256)
                and `--self-check` run before swapping the binary with `.prev` fallback.
              </Alert>
              {updateCheck ? (
                <Stack gap="xs">
                  <Text size="sm" className="ocean-mono">
                    Current: v{updateCheck.currentVersion} · Channel: {updateCheck.channel}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {updateCheck.message}
                  </Text>
                  {updateCheck.updateAvailable && updateCheck.availableVersion ? (
                    <Badge color="teal">
                      Available: v{updateCheck.availableVersion}
                    </Badge>
                  ) : null}
                </Stack>
              ) : null}
              <Group align="flex-end" wrap="wrap">
                <TextInput
                  label="Manifest URL Override (optional)"
                  placeholder="https://releases.example.com/latest.json"
                  value={updateManifestUrl}
                  onChange={(e) => setUpdateManifestUrl(e.currentTarget.value)}
                  style={{ flex: 1, minWidth: 240 }}
                />
                <Button
                  variant="default"
                  leftSection={<RefreshCw size={14} />}
                  onClick={() => api.checkLauncherUpdate().then(setUpdateCheck)}
                >
                  Check Now
                </Button>
                <Button
                  color="teal"
                  leftSection={<Download size={14} />}
                  onClick={() =>
                    api
                      .applyLauncherUpdate(updateManifestUrl.trim() || undefined)
                      .then(() =>
                        notifications.show({
                          color: 'teal',
                          title: 'Update staged/applied',
                          message: 'Self-update verification completed.',
                        }),
                      )
                  }
                >
                  Install Update
                </Button>
              </Group>
            </Stack>
          </Card>
        );
    }
  };

  return (
    <Box
      style={{
        display: 'grid',
        gridTemplateColumns: isNarrowViewport ? '1fr' : '240px 1fr',
        gap: '1rem',
        alignItems: 'start',
      }}
      data-testid="tools-view"
    >
      {isNarrowViewport ? (
        <Select
          label="Tools Section"
          data={SECTION_ITEMS.map((item) => ({ value: item.id, label: item.label }))}
          value={section}
          onChange={(v) => {
            if (v) {
              onSelectSection(v as ToolsSection);
            }
          }}
        />
      ) : (
        <Card withBorder p="xs" className="ocean-pane">
          <Stack gap={2}>
            {SECTION_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.id}
                  active={section === item.id}
                  label={item.label}
                  leftSection={<Icon size={15} />}
                  onClick={() => onSelectSection(item.id)}
                />
              );
            })}
          </Stack>
        </Card>
      )}

      <Box>{renderSection()}</Box>

      {/* Link Remote Launcher Modal */}
      <Modal
        opened={addNodeOpen}
        onClose={() => setAddNodeOpen(false)}
        title="Link Remote Neosco Launcher"
      >
        <Stack gap="sm">
          <TextInput
            label="Node Display Name"
            placeholder="Client Alpha Production"
            value={nodeDisplayName}
            onChange={(e) => setNodeDisplayName(e.currentTarget.value)}
            required
          />
          <Group grow>
            <TextInput
              label="Group"
              placeholder="Production Clients"
              value={nodeGroup}
              onChange={(e) => setNodeGroup(e.currentTarget.value)}
            />
            <TextInput
              label="Tags (comma-separated)"
              placeholder="eu, tier-1"
              value={nodeTags}
              onChange={(e) => setNodeTags(e.currentTarget.value)}
            />
          </Group>
          <TextInput
            label="Public HTTPS URL"
            placeholder="https://launcher.client-example.com"
            value={nodeUrl}
            onChange={(e) => setNodeUrl(e.currentTarget.value)}
            required
          />
          <PasswordInput
            label="Relay Token (write-only)"
            value={nodeToken}
            onChange={(e) => setNodeToken(e.currentTarget.value)}
            required
          />
          <Textarea
            label="Custom CA Certificate PEM (optional)"
            minRows={2}
            value={nodeCaPem}
            onChange={(e) => setNodeCaPem(e.currentTarget.value)}
          />
          <Switch
            label="Allow insecure HTTP (for local lab testing only)"
            checked={nodeAllowHttp}
            onChange={(e) => setNodeAllowHttp(e.currentTarget.checked)}
          />
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setAddNodeOpen(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => {
                if (!nodeDisplayName.trim() || !nodeUrl.trim() || !nodeToken.trim()) {
                  return;
                }
                void api
                  .createFleetNode({
                    displayName: nodeDisplayName.trim(),
                    groupName: nodeGroup.trim() || undefined,
                    tags: nodeTags
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                    url: nodeUrl.trim(),
                    caPem: nodeCaPem.trim() || undefined,
                    allowInsecureHttp: nodeAllowHttp,
                    relayToken: nodeToken.trim(),
                  })
                  .then(() => {
                    setAddNodeOpen(false);
                    setNodeDisplayName('');
                    setNodeGroup('');
                    setNodeTags('');
                    setNodeUrl('');
                    setNodeToken('');
                    setNodeCaPem('');
                    setNodeAllowHttp(false);
                    return loadSectionData();
                  });
              }}
            >
              Link Node
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Box>
  );
}
