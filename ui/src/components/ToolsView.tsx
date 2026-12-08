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
  FileButton,
  Group,
  Modal,
  MultiSelect,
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
import { SecurityRulesPanel } from './SecurityRuleEditor';
import type {
  ActivityEntry,
  AppRecord,
  ErrorPageDefaults,
  PortCheckResult,
  PortMapResponse,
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
  appsByEnv?: Record<string, AppRecord[]>;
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

const ALERT_EVENTS = [
  { value: 'app_crash_loop', label: 'An app keeps crashing' },
  { value: 'health_check_failed', label: 'A health check fails' },
  { value: 'backup_failed', label: 'A backup fails' },
  { value: 'low_disk_space', label: 'Disk space is low' },
  { value: 'tls_cert_expiring', label: 'A TLS certificate is expiring' },
  { value: 'secops_burst', label: 'A burst of blocked requests' },
];

function notifyError(title: string, err: unknown) {
  notifications.show({
    color: 'red',
    title,
    message: err instanceof Error ? err.message : 'Request failed',
    autoClose: 10_000,
  });
}

/** Merges security events by id (newest first), capped at 200 entries. */
export function mergeSecurityEvents(
  prev: SecurityEventRecord[],
  incoming: SecurityEventRecord[],
): SecurityEventRecord[] {
  const byId = new Map<number, SecurityEventRecord>();
  for (const ev of prev) byId.set(ev.id, ev);
  for (const ev of incoming) byId.set(ev.id, ev);
  return [...byId.values()].sort((a, b) => b.id - a.id).slice(0, 200);
}

const STAGE_LABELS: Record<string, string> = {
  geo_ip: 'Country (GeoIP) rules',
  geoip: 'Country (GeoIP) rules',
  ip_rules: 'IP allow / deny rules',
  rate_limit: 'Rate limiting',
  maintenance: 'Maintenance mode',
  path_deny: 'Path rules',
  hardening_waf: 'Request hardening + WAF',
};

const SAMPLE_PLACEHOLDERS: Record<string, string> = {
  '{{title}}': 'Service Unavailable',
  '{{message}}': 'The application is temporarily unavailable.',
  '{{requestId}}': '3f9c0e7a-sample',
  '{{environment}}': 'production',
  '{{app}}': 'api',
  '{{retryAfter}}': '300',
};

function renderTemplatePreview(template: string, status: string): string {
  let out = template.split('{{status}}').join(status);
  for (const [key, value] of Object.entries(SAMPLE_PLACEHOLDERS)) {
    out = out.split(key).join(value);
  }
  return out;
}

function formatBytes(n: number): string {
  if (!Number.isFinite(n)) return 'n/a';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function ToolsView({
  api,
  section,
  onSelectSection,
  environments,
  appsByEnv = {},
  activeNodeId,
  onSwitchNode,
  isNarrowViewport,
  onRefreshWorkspace,
}: ToolsViewProps) {
  // Environments tools
  const [cloneSource, setCloneSource] = useState('');
  const [cloneTargetSlug, setCloneTargetSlug] = useState('');
  const [cloneTargetName, setCloneTargetName] = useState('');
  const [importSlug, setImportSlug] = useState('');
  const [configOverwrite, setConfigOverwrite] = useState(false);
  const [configImportResult, setConfigImportResult] = useState('');
  const [importBusy, setImportBusy] = useState(false);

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
  const [oracleBusy, setOracleBusy] = useState(false);

  // Ports
  const [portMap, setPortMap] = useState<PortMapResponse | null>(null);
  const [checkPortNum, setCheckPortNum] = useState<number>(41100);
  const [portCheckResult, setPortCheckResult] = useState<PortCheckResult | null>(null);
  const [blockEdits, setBlockEdits] = useState<Record<string, number>>({});

  // System Backup / Config
  const [bundlePassphrase, setBundlePassphrase] = useState('');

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
  const [bans, setBans] = useState<BanEntry[]>([]);
  const [banCidr, setBanCidr] = useState('');
  const [banReason, setBanReason] = useState('');
  const [secEvents, setSecEvents] = useState<SecurityEventRecord[]>([]);
  const [secStreamLive, setSecStreamLive] = useState(false);
  const [twoFactorStatus, setTwoFactorStatus] = useState<TwoFactorStatus | null>(null);
  const [twoFactorEnroll, setTwoFactorEnroll] = useState<TwoFactorEnrollment | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);

  // Error pages
  const [globalErrorPages, setGlobalErrorPages] = useState<ErrorPageRecord[]>([]);
  const [errorDefaults, setErrorDefaults] = useState<ErrorPageDefaults | null>(null);
  const [globalErrCode, setGlobalErrCode] = useState('503');
  const [globalErrHtml, setGlobalErrHtml] = useState('');

  // Alerts
  const [webhooks, setWebhooks] = useState<WebhookSummary[]>([]);
  const [whName, setWhName] = useState('');
  const [whKind, setWhKind] = useState<'slack' | 'discord' | 'teams' | 'generic_json'>('slack');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>([
    'app_crash_loop',
    'health_check_failed',
    'backup_failed',
    'low_disk_space',
  ]);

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
  // Full stored OTel settings; the form edits a few fields and sends the rest back unchanged
  // because the engine replaces the whole record.
  const [otelLoaded, setOtelLoaded] = useState<Record<string, unknown>>({});
  const [otelServiceName, setOtelServiceName] = useState('neosco-launcher');
  const [otelSampler, setOtelSampler] = useState<number>(1);
  const [otelInjectEnv, setOtelInjectEnv] = useState(false);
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
        setSecEvents(mergeSecurityEvents([], evs.events ?? []));
        setTwoFactorStatus(tf);
      } else if (section === 'error-pages') {
        const [pages, defaults] = await Promise.all([
          api.listGlobalErrorPages(),
          api.getErrorPageDefaults(),
        ]);
        setGlobalErrorPages(pages);
        setErrorDefaults(defaults);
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
        setOtelLoaded(otel);
        setOtelServiceName(
          typeof otel.serviceName === 'string' ? otel.serviceName : 'neosco-launcher',
        );
        setOtelSampler(typeof otel.tracesSamplerArg === 'number' ? otel.tracesSamplerArg : 1);
        setOtelInjectEnv(Boolean(otel.injectAppEnv));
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
        // The stream replays recent events on (re)connect; merge by id so nothing duplicates.
        setSecEvents((prev) => mergeSecurityEvents(prev, [parsed]));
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
    try {
      const name = await api.download(
        '/system/backup?bundle=true',
        'neosco-launcher-backup-bundle.zip',
        { method: 'POST', body: JSON.stringify({ passphrase: bundlePassphrase }) },
      );
      notifications.show({ color: 'teal', title: 'Backup bundle downloaded', message: name });
    } catch (err) {
      notifyError('Backup bundle failed', err);
    }
  };

  const handleDownloadStateDb = async () => {
    try {
      const name = await api.download('/system/backup', 'neosco-launcher-state.db');
      notifications.show({ color: 'teal', title: 'State database downloaded', message: name });
    } catch (err) {
      notifyError('Download failed', err);
    }
  };

  const handleStartTotp = async () => {
    setTotpBusy(true);
    try {
      setTwoFactorEnroll(await api.start2faEnrollment());
      setTotpConfirmCode('');
      setTwoFactorStatus(await api.get2faStatus());
    } catch (err) {
      notifyError('Could not start 2FA enrollment', err);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleConfirmTotp = async () => {
    const code = totpConfirmCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(code)) {
      notifications.show({
        color: 'red',
        title: 'Enter the 6-digit code',
        message: 'Type the current code shown by your authenticator app.',
      });
      return;
    }
    setTotpBusy(true);
    try {
      await api.confirm2fa(code);
      setTwoFactorEnroll(null);
      setTotpConfirmCode('');
      setTwoFactorStatus(await api.get2faStatus());
      notifications.show({
        color: 'teal',
        title: 'Two-factor authentication enabled',
        message: 'Password logins now also require a code from your authenticator app.',
      });
    } catch (err) {
      notifyError('Code not accepted', err);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleCancelTotp = async () => {
    setTotpBusy(true);
    try {
      setTwoFactorStatus(await api.disable2fa());
      setTwoFactorEnroll(null);
      setTotpConfirmCode('');
    } catch (err) {
      notifyError('Could not cancel enrollment', err);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTotp = async () => {
    if (!totpDisableCode.trim()) {
      notifications.show({
        color: 'red',
        title: 'Code required',
        message: 'Enter a current 6-digit code or one of your recovery codes.',
      });
      return;
    }
    setTotpBusy(true);
    try {
      setTwoFactorStatus(await api.disable2fa(totpDisableCode.trim()));
      setTotpDisableCode('');
      notifications.show({ color: 'teal', title: 'Two-factor authentication disabled', message: '' });
    } catch (err) {
      notifyError('2FA not disabled', err);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleCheckPort = async () => {
    try {
      setPortCheckResult(await api.checkPort(checkPortNum));
    } catch (err) {
      notifyError('Port check failed', err);
    }
  };

  const handleMoveBlock = async (slug: string) => {
    const idx = blockEdits[slug];
    if (idx === undefined) return;
    try {
      await api.setEnvironmentPortBlock(slug, idx);
      notifications.show({
        color: 'teal',
        title: 'Port block changed',
        message: `${slug} now uses block ${idx}. Apps get new ports on their next start.`,
      });
      setBlockEdits((prev) => {
        const next = { ...prev };
        delete next[slug];
        return next;
      });
      await loadSectionData();
    } catch (err) {
      notifyError('Could not change port block', err);
    }
  };

  const selectErrorCode = (code: string) => {
    setGlobalErrCode(code);
    const existing = globalErrorPages.find((p) => String(p.statusCode) === code);
    setGlobalErrHtml(existing?.templateHtml ?? '');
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
                                  void api
                                    .testFleetNode(node.nodeId)
                                    .then((r) => {
                                      const ok = r.ok === true;
                                      notifications.show({
                                        color: ok ? 'teal' : 'red',
                                        title: ok
                                          ? `${node.displayName} is reachable`
                                          : `${node.displayName} is not reachable`,
                                        message: `${String(r.message ?? '')}${
                                          typeof r.latencyMs === 'number' && ok
                                            ? ` (${r.latencyMs} ms)`
                                            : ''
                                        }`,
                                        autoClose: ok ? 5_000 : 15_000,
                                      });
                                    })
                                    .catch((err) => notifyError('Node test failed', err))
                                }
                              >
                                Test
                              </Button>
                              <Button
                                size="xs"
                                color="red"
                                variant="subtle"
                                onClick={() =>
                                  void api
                                    .deleteFleetNode(node.nodeId)
                                    .then(loadSectionData)
                                    .catch((err) => notifyError('Remove failed', err))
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
                          .catch((err) => notifyError('Relay config not saved', err))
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
                </Group>
                <Divider label="CrowdSec (optional)" labelPosition="left" />
                <Text size="xs" c="dimmed">
                  Built in and always on: the WAF, request hardening, rate limits and auto-ban.
                  CrowdSec is optional: it is a separate service that shares a community IP
                  blocklist. If a CrowdSec agent (LAPI) runs on this host or your network, the
                  launcher can pull its ban decisions into the Unified Blocklist. You need the LAPI
                  URL and a bouncer key created with{' '}
                  <Code>cscli bouncers add neosco-launcher</Code>.
                </Text>
                <Switch
                  label="Pull ban decisions from CrowdSec"
                  checked={crowdsecEnabled}
                  onChange={(e) => setCrowdsecEnabled(e.currentTarget.checked)}
                />
                {crowdsecEnabled ? (
                  <Group grow={!isNarrowViewport}>
                    <TextInput
                      label="CrowdSec LAPI URL"
                      placeholder="http://127.0.0.1:8080"
                      value={crowdsecUrl}
                      onChange={(e) => setCrowdsecUrl(e.currentTarget.value)}
                    />
                    <PasswordInput
                      label={
                        (secConfig?.crowdsec as { apiKeySet?: boolean } | undefined)?.apiKeySet
                          ? 'Bouncer API key (stored; type to replace)'
                          : 'Bouncer API key'
                      }
                      placeholder="••••••••"
                      value={crowdsecApiKey}
                      onChange={(e) => setCrowdsecApiKey(e.currentTarget.value)}
                    />
                  </Group>
                ) : null}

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
                      <Text size="xs">
                        {idx + 1}. {STAGE_LABELS[st] ?? st}{' '}
                        <Text span size="xs" c="dimmed" className="ocean-mono">
                          ({st})
                        </Text>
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

            {/* Typed, multi-target security rules */}
            <Card withBorder p="md" className="ocean-pane-elevated">
              <SecurityRulesPanel
                api={api}
                rules={rules}
                environments={environments}
                appsByEnv={appsByEnv}
                geoipLoaded={Boolean(
                  (secConfig?.geoipStatus as { loaded?: boolean } | undefined)?.loaded,
                )}
                onChanged={loadSectionData}
              />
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
                    Security Events (latest {Math.min(secEvents.length, 40)} of{' '}
                    {secEvents.length})
                  </Text>
                  <Switch
                    label="Live updates"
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
                <Group justify="space-between">
                  <Text fw={700} size="md">
                    Two-factor authentication (authenticator app)
                  </Text>
                  <Badge color={twoFactorStatus?.enabled ? 'teal' : 'gray'}>
                    {twoFactorStatus?.enabled
                      ? 'Enabled'
                      : twoFactorStatus?.pendingEnrollment
                        ? 'Enrollment pending'
                        : 'Disabled'}
                  </Badge>
                </Group>
                <Text size="xs" c="dimmed">
                  Adds a 6-digit code to password logins. It only protects password sign-in: while
                  the launcher runs without a password (auth mode &quot;none&quot;), no code is asked
                  for.
                </Text>

                {twoFactorStatus?.enabled ? (
                  <Stack gap="xs">
                    <Text size="xs">
                      Recovery codes left: {twoFactorStatus.remainingRecoveryCodes}
                    </Text>
                    <Group align="flex-end" wrap="wrap">
                      <TextInput
                        label="Current code or recovery code"
                        value={totpDisableCode}
                        onChange={(e) => setTotpDisableCode(e.currentTarget.value)}
                        w={240}
                        autoComplete="one-time-code"
                      />
                      <Button
                        color="red"
                        variant="light"
                        loading={totpBusy}
                        onClick={handleDisableTotp}
                      >
                        Disable 2FA
                      </Button>
                    </Group>
                  </Stack>
                ) : twoFactorEnroll ? (
                  <Stack gap="sm">
                    <Text size="sm" fw={600}>
                      1. Scan this QR code with your authenticator app
                    </Text>
                    <Group align="flex-start" wrap="wrap" gap="lg">
                      <Box p={8} style={{ background: '#fff', borderRadius: 8, lineHeight: 0 }}>
                        <img
                          src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(twoFactorEnroll.qrSvg)}`}
                          alt="TOTP enrollment QR code"
                          width={200}
                          height={200}
                        />
                      </Box>
                      <Stack gap={4} style={{ flex: 1, minWidth: 220 }}>
                        <Text size="xs" c="dimmed">
                          Can&apos;t scan? Enter this key manually (time-based, 6 digits, 30 s):
                        </Text>
                        <Group gap="xs">
                          <Code>{twoFactorEnroll.secretBase32}</Code>
                          <CopyButton value={twoFactorEnroll.secretBase32}>
                            {({ copied, copy }) => (
                              <Button size="xs" variant="subtle" onClick={copy}>
                                {copied ? 'Copied' : 'Copy'}
                              </Button>
                            )}
                          </CopyButton>
                        </Group>
                      </Stack>
                    </Group>
                    <Text size="sm" fw={600}>
                      2. Save these recovery codes somewhere safe
                    </Text>
                    <Text size="xs" c="dimmed">
                      Each code works once if you lose your device. They are shown only now.
                    </Text>
                    <Group gap="xs">
                      {twoFactorEnroll.recoveryCodes.map((c) => (
                        <Code key={c}>{c}</Code>
                      ))}
                      <CopyButton value={twoFactorEnroll.recoveryCodes.join('\n')}>
                        {({ copied, copy }) => (
                          <Button size="xs" variant="subtle" onClick={copy}>
                            {copied ? 'Copied' : 'Copy all'}
                          </Button>
                        )}
                      </CopyButton>
                    </Group>
                    <Text size="sm" fw={600}>
                      3. Enter the code from the app to turn 2FA on
                    </Text>
                    <Group align="flex-end" wrap="wrap">
                      <TextInput
                        label="6-digit code"
                        value={totpConfirmCode}
                        onChange={(e) => setTotpConfirmCode(e.currentTarget.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void handleConfirmTotp();
                        }}
                        w={160}
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={7}
                      />
                      <Button loading={totpBusy} onClick={handleConfirmTotp}>
                        Verify and enable
                      </Button>
                      <Button variant="default" disabled={totpBusy} onClick={handleCancelTotp}>
                        Cancel
                      </Button>
                    </Group>
                  </Stack>
                ) : (
                  <Group>
                    <Button size="xs" loading={totpBusy} onClick={handleStartTotp}>
                      {twoFactorStatus?.pendingEnrollment ? 'Restart enrollment' : 'Set up 2FA'}
                    </Button>
                    {twoFactorStatus?.pendingEnrollment ? (
                      <Text size="xs" c="dimmed">
                        A previous enrollment was not confirmed; 2FA is still off.
                      </Text>
                    ) : null}
                  </Group>
                )}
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
                <Text size="xs" c="dimmed">
                  The repository is the Artifact Keeper repository key (one name, no slashes).
                  Saving an existing name updates it; leave the token blank to keep the stored one.
                </Text>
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
                    disabled={!srcName.trim() || !srcUrl.trim()}
                    onClick={() =>
                      void api
                        .upsertReleaseSource(srcName.trim(), {
                          url: srcUrl.trim(),
                          repository: srcRepo.trim() || undefined,
                          // The engine field is `readToken`; blank keeps the stored token.
                          readToken: srcToken || undefined,
                          isDefault: srcDefault,
                        })
                        .then(() => {
                          notifications.show({
                            color: 'teal',
                            title: 'Release source saved',
                            message: `${srcName.trim()} — use Test to check access.`,
                          });
                          setSrcName('');
                          setSrcUrl('');
                          setSrcRepo('');
                          setSrcToken('');
                          setSrcDefault(false);
                          return loadSectionData();
                        })
                        .catch((err) => notifyError('Release source not saved', err))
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
                        variant="subtle"
                        onClick={() => {
                          setSrcName(s.name);
                          setSrcUrl(s.url);
                          setSrcRepo(s.repository ?? '');
                          setSrcToken('');
                          setSrcDefault(s.isDefault);
                        }}
                      >
                        Edit
                      </Button>
                      <Button
                        size="xs"
                        variant="default"
                        onClick={() =>
                          void api
                            .testReleaseSource(s.name)
                            .then((r) => {
                              const ok = r.reachable && r.authenticated;
                              notifications.show({
                                color: ok ? 'teal' : 'red',
                                title: ok
                                  ? `${s.name}: reachable and authorized`
                                  : !r.reachable
                                    ? `${s.name}: not reachable`
                                    : `${s.name}: access denied (check the token)`,
                                message: `HTTP ${r.statusCode} in ${r.latencyMs} ms — ${r.message}`,
                                autoClose: ok ? 5_000 : 15_000,
                              });
                            })
                            .catch((err) => notifyError(`Test of ${s.name} failed`, err))
                        }
                      >
                        Test
                      </Button>
                      <Button
                        size="xs"
                        color="red"
                        variant="subtle"
                        onClick={() =>
                          void api
                            .deleteReleaseSource(s.name)
                            .then(loadSectionData)
                            .catch((err) => notifyError('Remove failed', err))
                        }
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
                        })
                        .catch((err) => notifyError('Clone failed', err));
                    }}
                  >
                    Clone Environment
                  </Button>
                </Group>
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Import Environment
                </Text>
                <Text size="xs" c="dimmed">
                  Load a JSON file made with “Export JSON” in an environment’s settings (gear icon).
                  Secret values are never exported: re-enter them after importing. To import a copy
                  next to the original, give it a new slug — its domains (and its apps’ domains) are then
                  cleared so they don’t clash.
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <TextInput
                    label="New slug (optional)"
                    placeholder="keep the slug from the file"
                    className="ocean-mono"
                    value={importSlug}
                    onChange={(e) => setImportSlug(e.currentTarget.value)}
                  />
                  <FileButton
                    accept="application/json,.json"
                    onChange={(file) => {
                      if (!file) return;
                      setImportBusy(true);
                      void file
                        .text()
                        .then(async (text) => {
                          const snapshot = JSON.parse(text) as Record<string, unknown>;
                          const env = snapshot.environment as Record<string, unknown> | undefined;
                          if (!env || typeof env.slug !== 'string') {
                            throw new Error('Not an environment export (missing environment.slug).');
                          }
                          const newSlug = importSlug.trim();
                          if (newSlug && newSlug !== env.slug) {
                            snapshot.environment = { ...env, slug: newSlug, alias: null, domains: [] };
                            if (Array.isArray(snapshot.apps)) {
                              snapshot.apps = (snapshot.apps as Array<Record<string, unknown>>).map(
                                (a) => ({ ...a, domains: [] }),
                              );
                            }
                          }
                          await api.importEnvironment(snapshot);
                          setImportSlug('');
                          await onRefreshWorkspace();
                          notifications.show({
                            color: 'teal',
                            title: 'Environment imported',
                            message: newSlug || env.slug,
                          });
                        })
                        .catch((err) => notifyError('Import failed', err))
                        .finally(() => setImportBusy(false));
                    }}
                  >
                    {(props) => (
                      <Button {...props} loading={importBusy} variant="light">
                        Choose JSON file…
                      </Button>
                    )}
                  </FileButton>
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
                    Install folder: {oracleStatus.installDir}
                    {oracleStatus.version ? ` · version ${oracleStatus.version}` : ''}
                  </Text>
                  {!oracleStatus.compiledWithOdpi ? (
                    <Alert color="yellow" title="Oracle queries are not available in this build">
                      This launcher was built without Oracle (ODPI-C) support, so the SQL console
                      and schema browser cannot connect to Oracle even with the client installed.
                      Oracle backups use the separate exp/imp tools (see Diagnostics).
                    </Alert>
                  ) : null}
                  {oracleStatus.catalogEntry ? (
                    <>
                      <Text size="xs" c="dimmed">
                        Installs Oracle Instant Client Basic Light{' '}
                        {oracleStatus.catalogEntry.version} from Oracle (checksum verified). Use a
                        mirror if this machine cannot reach download.oracle.com — the file name{' '}
                        <Code>{oracleStatus.catalogEntry.filename}</Code> is appended to it.
                      </Text>
                      <Group align="flex-end" wrap="wrap">
                        <TextInput
                          label="Mirror base URL (optional)"
                          placeholder="https://mirror.example.com/oracle"
                          value={oracleUrl}
                          onChange={(e) => setOracleUrl(e.currentTarget.value)}
                          style={{ flex: 1, minWidth: 240 }}
                        />
                        <Button
                          leftSection={<Download size={14} />}
                          loading={oracleBusy}
                          onClick={() => {
                            setOracleBusy(true);
                            void api
                              .downloadOracleDriver(oracleUrl.trim() || undefined)
                              .then((res) => {
                                setOracleStatus(res);
                                notifications.show({
                                  color: res.installed ? 'teal' : 'orange',
                                  title: res.installed
                                    ? 'Oracle Instant Client installed'
                                    : 'Downloaded, but the client library was not found',
                                  message: res.detectedLibraryPath ?? res.installDir,
                                });
                              })
                              .catch((err) => notifyError('Oracle driver install failed', err))
                              .finally(() => setOracleBusy(false));
                          }}
                        >
                          {oracleStatus.installed ? 'Reinstall' : 'Download and install'}
                        </Button>
                      </Group>
                    </>
                  ) : (
                    <Text size="xs" c="dimmed">
                      No automatic download for {oracleStatus.platform} (Oracle ships macOS clients
                      only as .dmg images). Install Instant Client manually into the folder above.
                    </Text>
                  )}
                </>
              ) : (
                <Text size="xs" c="dimmed">
                  Loading driver telemetry…
                </Text>
              )}
            </Stack>
          </Card>
        );

      case 'ports': {
        const blockSize = portMap?.blockSize ?? 16;
        const [rangeStart, rangeEnd] = (portMap?.portRange ?? '41000-41999')
          .split('-')
          .map((v) => Number(v));
        const maxBlockIndex = Math.max(
          1,
          Math.floor(((rangeEnd ?? 41999) - (rangeStart ?? 41000) + 1) / blockSize) - 1,
        );
        const envState = (slug: string) =>
          environments.find((e) => e.slug === slug)?.desiredState ?? 'STOPPED';
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Port allocation
                </Text>
                <Text size="xs" c="dimmed">
                  Apps listen on loopback ports from the range{' '}
                  <Code>{portMap?.portRange ?? '…'}</Code>, split into blocks of {blockSize}. Block
                  0 belongs to the launcher itself (its admin listener runs there), so it always
                  shows as in use. Every environment gets its own block automatically when it
                  first starts; its apps take ports from that block. The range and block size are
                  set with <Code>NEOSCO_PORT_RANGE</Code> / <Code>NEOSCO_PORT_BLOCK_SIZE</Code> at
                  engine start. To move an environment to another block, stop it first.
                </Text>
                <Table striped withTableBorder>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Block</Table.Th>
                      <Table.Th>Ports</Table.Th>
                      <Table.Th>Used by</Table.Th>
                      <Table.Th>Change</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {portMap ? (
                      <Table.Tr>
                        <Table.Td className="ocean-mono">0</Table.Td>
                        <Table.Td className="ocean-mono">
                          {portMap.block0.basePort}–{portMap.block0.endPort}
                        </Table.Td>
                        <Table.Td>
                          <Badge color="grape" variant="light">
                            Launcher (reserved)
                          </Badge>
                        </Table.Td>
                        <Table.Td />
                      </Table.Tr>
                    ) : null}
                    {(portMap?.blocks ?? []).map((b) => {
                      const running = envState(b.environment) === 'RUNNING';
                      return (
                        <Table.Tr key={b.environment}>
                          <Table.Td className="ocean-mono">{b.blockIndex}</Table.Td>
                          <Table.Td className="ocean-mono">
                            {b.basePort}–{b.basePort + b.blockSize - 1}
                          </Table.Td>
                          <Table.Td>
                            <Text size="sm">{b.environment}</Text>
                          </Table.Td>
                          <Table.Td>
                            <Group gap={6} wrap="nowrap">
                              <NumberInput
                                size="xs"
                                w={90}
                                min={1}
                                max={maxBlockIndex}
                                disabled={running}
                                value={blockEdits[b.environment] ?? b.blockIndex}
                                onChange={(v) =>
                                  setBlockEdits((prev) => ({
                                    ...prev,
                                    [b.environment]: Number(v) || b.blockIndex,
                                  }))
                                }
                                aria-label={`Block for ${b.environment}`}
                              />
                              <Button
                                size="xs"
                                variant="light"
                                disabled={
                                  running ||
                                  blockEdits[b.environment] === undefined ||
                                  blockEdits[b.environment] === b.blockIndex
                                }
                                onClick={() => void handleMoveBlock(b.environment)}
                              >
                                Save
                              </Button>
                              {running ? (
                                <Text size="xs" c="dimmed">
                                  stop env to change
                                </Text>
                              ) : null}
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      );
                    })}
                  </Table.Tbody>
                </Table>
                {(portMap?.blocks.length ?? 0) === 0 ? (
                  <Text size="xs" c="dimmed">
                    No environment has a port block yet; one is assigned when an environment
                    starts for the first time.
                  </Text>
                ) : null}
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Ports in use by apps ({portMap?.activeProcessPorts.length ?? 0})
                </Text>
                {(portMap?.activeProcessPorts.length ?? 0) > 0 ? (
                  <Table striped withTableBorder>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Port</Table.Th>
                        <Table.Th>App</Table.Th>
                        <Table.Th>PID</Table.Th>
                        <Table.Th>State</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {portMap?.activeProcessPorts.map((p) => (
                        <Table.Tr key={`${p.environment}/${p.app}/${p.port}`}>
                          <Table.Td className="ocean-mono">{p.port}</Table.Td>
                          <Table.Td>
                            {p.environment}/{p.app}
                          </Table.Td>
                          <Table.Td className="ocean-mono">{p.pid ?? '—'}</Table.Td>
                          <Table.Td>{p.state}</Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                ) : (
                  <Text size="xs" c="dimmed">
                    No app processes are running.
                  </Text>
                )}
              </Stack>
            </Card>

            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Check a port
                </Text>
                <Text size="xs" c="dimmed">
                  Tells you whether a port is free on 127.0.0.1, owned by a running app, or
                  reserved for the launcher. Useful before pinning an app to a fixed port.
                </Text>
                <Group align="flex-end">
                  <NumberInput
                    label="Port"
                    value={checkPortNum}
                    onChange={(v) => setCheckPortNum(Number(v) || 0)}
                    min={1}
                    max={65535}
                    w={140}
                  />
                  <Button variant="light" onClick={() => void handleCheckPort()}>
                    Check
                  </Button>
                </Group>
                {portCheckResult ? (
                  <Alert
                    color={portCheckResult.available ? 'teal' : 'orange'}
                    title={`Port ${portCheckResult.port}: ${
                      portCheckResult.available ? 'free' : 'not available'
                    }`}
                  >
                    {portCheckResult.reason}
                    {!portCheckResult.inRange ? ' (outside the launcher port range)' : ''}
                  </Alert>
                ) : null}
              </Stack>
            </Card>
          </Stack>
        );
      }

      case 'backups':
        return (
          <Card withBorder p="md" className="ocean-pane-elevated">
            <Stack gap="sm">
              <Text fw={700} size="md">
                System backups
              </Text>
              <Text size="xs" c="dimmed">
                The state database holds the launcher configuration (environments, apps, rules,
                settings). Secrets inside it stay encrypted with this machine&apos;s master key, so
                it can only be restored here. The encrypted bundle also contains the master key,
                protected by your passphrase, so it can be restored on another machine.
              </Text>
              <Group wrap="wrap">
                <Button
                  leftSection={<Download size={14} />}
                  variant="light"
                  onClick={() => void handleDownloadStateDb()}
                >
                  Download state database
                </Button>
              </Group>
              <Divider />
              <Group align="flex-end" wrap="wrap">
                <PasswordInput
                  label="Bundle passphrase"
                  value={bundlePassphrase}
                  onChange={(e) => setBundlePassphrase(e.currentTarget.value)}
                  style={{ flex: 1, minWidth: 220 }}
                />
                <Button leftSection={<Download size={14} />} onClick={handleDownloadBundle}>
                  Download encrypted bundle (.zip)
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
              <Text size="xs" c="dimmed">
                The export holds environments (with apps, maintenance windows and security rules),
                global SecOps settings and release sources. Secrets are never exported: secret
                values, release-source tokens, webhook URLs, fleet node tokens and OTel headers must
                be entered again after importing. Webhooks, fleet nodes and OTel settings are listed
                in the file for reference only.
              </Text>
              <Group gap="xs" align="flex-end">
                <Button
                  leftSection={<Download size={14} />}
                  variant="light"
                  onClick={() =>
                    void api
                      .download('/system/config/export', 'neosco-launcher-config.json')
                      .catch((err) => notifyError('Export failed', err))
                  }
                >
                  Download export
                </Button>
                <FileButton
                  accept="application/json,.json"
                  onChange={(file) => {
                    if (!file) return;
                    void file
                      .text()
                      .then(async (text) => {
                        const parsed = JSON.parse(text) as Record<string, unknown>;
                        if (!Array.isArray(parsed.environments) && !parsed.security) {
                          throw new Error('This file is not a launcher configuration export.');
                        }
                        const res = await api.importSystemConfig({
                          ...parsed,
                          overwrite: configOverwrite,
                        });
                        await onRefreshWorkspace();
                        const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
                        const secrets = Array.isArray(res.missingSecrets)
                          ? (res.missingSecrets as Array<{ environment: string; name: string }>)
                          : [];
                        const needToken = list(res.releaseSourcesNeedingToken);
                        setConfigImportResult(
                          [
                            `Environments: ${list(res.importedEnvironments).join(', ') || 'none'}`,
                            `Release sources: ${list(res.importedReleaseSources).join(', ') || 'none'}`,
                            secrets.length
                              ? `Re-enter secrets: ${secrets.map((s) => `${s.environment}/${s.name}`).join(', ')}`
                              : '',
                            needToken.length
                              ? `Re-enter release-source tokens: ${needToken.join(', ')}`
                              : '',
                          ]
                            .filter(Boolean)
                            .join('\n'),
                        );
                        notifications.show({
                          color: 'teal',
                          title: 'Configuration imported',
                          message: 'See the summary below for anything to re-enter.',
                        });
                      })
                      .catch((err) => notifyError('Import failed', err));
                  }}
                >
                  {(props) => (
                    <Button {...props} leftSection={<Upload size={14} />}>
                      Import from file…
                    </Button>
                  )}
                </FileButton>
                <Switch
                  label="Overwrite environments that already exist"
                  checked={configOverwrite}
                  onChange={(e) => setConfigOverwrite(e.currentTarget.checked)}
                />
              </Group>
              {configImportResult ? (
                <Alert color="teal" title="Import summary">
                  <Text size="xs" style={{ whiteSpace: 'pre-line' }}>
                    {configImportResult}
                  </Text>
                </Alert>
              ) : null}
            </Stack>
          </Card>
        );

      case 'error-pages': {
        const codes = (errorDefaults?.statusCodes ?? [403, 404, 429, 502, 503]).map(String);
        const existing = globalErrorPages.find((p) => String(p.statusCode) === globalErrCode);
        const effectiveHtml = globalErrHtml || errorDefaults?.templateHtml || '';
        return (
          <Stack gap="md">
            <Card withBorder p="md" className="ocean-pane-elevated">
              <Stack gap="sm">
                <Text fw={700} size="md">
                  Error pages
                </Text>
                <Text size="xs" c="dimmed">
                  When the launcher itself answers with an error (blocked by the WAF, rate limited,
                  app down, maintenance, unknown route), it picks the response format from the
                  request: browsers get HTML, API clients asking for JSON or XML get a fixed JSON/XML
                  body. Only the HTML page is customizable, per status code. Templates set here are
                  global; environments and apps can override them in their own Error Pages tab
                  (app → environment → global → built-in).
                </Text>
                <Text size="xs" c="dimmed">
                  Placeholders (HTML-escaped automatically):{' '}
                  {(errorDefaults?.placeholders ?? []).map((ph) => (
                    <Code key={ph} mr={4}>
                      {ph}
                    </Code>
                  ))}
                </Text>
                <Group align="flex-end" wrap="wrap">
                  <Select
                    label="HTTP status"
                    data={codes}
                    value={globalErrCode}
                    onChange={(v) => selectErrorCode(v ?? '503')}
                    w={140}
                    allowDeselect={false}
                  />
                  <Badge color={existing ? 'teal' : 'gray'} variant="light">
                    {existing ? 'Custom template' : 'Using built-in page'}
                  </Badge>
                  <Button
                    size="xs"
                    variant="subtle"
                    onClick={() => setGlobalErrHtml(errorDefaults?.templateHtml ?? '')}
                  >
                    Start from built-in template
                  </Button>
                </Group>
                <Textarea
                  label={`HTML for status ${globalErrCode}`}
                  placeholder="Leave empty and press 'Start from built-in template' to customize"
                  value={globalErrHtml}
                  onChange={(e) => setGlobalErrHtml(e.currentTarget.value)}
                  minRows={6}
                  maxRows={18}
                  autosize
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                />
                <Group justify="flex-end" gap="xs">
                  {existing ? (
                    <Button
                      color="red"
                      variant="subtle"
                      onClick={() =>
                        api
                          .deleteGlobalErrorPage(existing.statusCode)
                          .then(() => {
                            setGlobalErrHtml('');
                            return loadSectionData();
                          })
                          .catch((err: unknown) => notifyError('Remove failed', err))
                      }
                    >
                      Revert to built-in
                    </Button>
                  ) : null}
                  <Button
                    disabled={!globalErrHtml.trim()}
                    onClick={() =>
                      api
                        .putGlobalErrorPage({
                          statusCode: Number(globalErrCode),
                          templateHtml: globalErrHtml,
                        })
                        .then(() => {
                          notifications.show({
                            color: 'teal',
                            title: `Error page ${globalErrCode} saved`,
                            message: 'Applies immediately to HTML responses.',
                          });
                          return loadSectionData();
                        })
                        .catch((err: unknown) => notifyError('Save failed', err))
                    }
                  >
                    Save template
                  </Button>
                </Group>
                <Text size="sm" fw={600}>
                  Preview (sample values)
                </Text>
                <Box
                  component="iframe"
                  title="Error page preview"
                  sandbox=""
                  srcDoc={renderTemplatePreview(effectiveHtml, globalErrCode)}
                  style={{
                    width: '100%',
                    height: 320,
                    border: '1px solid var(--ocean-border)',
                    borderRadius: 8,
                    background: '#fff',
                  }}
                />
              </Stack>
            </Card>
            {globalErrorPages.length > 0 ? (
              <Card withBorder p="md" className="ocean-pane-elevated">
                <Text fw={600} size="sm" mb="xs">
                  Custom global templates
                </Text>
                <Group gap="xs">
                  {globalErrorPages.map((p) => (
                    <Button
                      key={p.statusCode}
                      size="xs"
                      variant={String(p.statusCode) === globalErrCode ? 'filled' : 'light'}
                      onClick={() => selectErrorCode(String(p.statusCode))}
                    >
                      HTTP {p.statusCode}
                    </Button>
                  ))}
                </Group>
              </Card>
            ) : null}
          </Stack>
        );
      }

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
              <MultiSelect
                label="Send an alert when"
                data={ALERT_EVENTS}
                value={whEvents}
                onChange={setWhEvents}
              />
              <Text size="xs" c="dimmed">
                Saving an existing name updates it; leave the URL and secret blank to keep the stored
                ones.
              </Text>
              <Group justify="flex-end">
                <Button
                  onClick={() => {
                    const exists = webhooks.some((w) => w.name === whName.trim());
                    if (!whName.trim() || (!whUrl.trim() && !exists)) {
                      notifications.show({
                        color: 'red',
                        title: 'Name and URL required',
                        message: 'Enter a name and the webhook URL.',
                      });
                      return;
                    }
                    if (whEvents.length === 0) {
                      notifications.show({
                        color: 'red',
                        title: 'No events selected',
                        message: 'Pick at least one event to alert on.',
                      });
                      return;
                    }
                    void api
                      .putWebhook(whName.trim(), {
                        kind: whKind,
                        url: whUrl.trim() || undefined,
                        signingSecret: whSecret || undefined,
                        events: whEvents,
                        enabled: true,
                      })
                      .then(() => {
                        notifications.show({
                          color: 'teal',
                          title: 'Webhook saved',
                          message: `${whName.trim()} — use Test to send a sample alert.`,
                        });
                        setWhName('');
                        setWhUrl('');
                        setWhSecret('');
                        return loadSectionData();
                      })
                      .catch((err) => notifyError('Webhook not saved', err));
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
                    <Text size="xs" c="dimmed">
                      {w.events
                        .map((e) => ALERT_EVENTS.find((a) => a.value === e)?.label ?? e)
                        .join(', ')}
                    </Text>
                  </Box>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="subtle"
                      onClick={() => {
                        setWhName(w.name);
                        setWhKind(w.kind);
                        setWhUrl('');
                        setWhSecret('');
                        setWhEvents(w.events);
                      }}
                    >
                      Edit
                    </Button>
                    <Button
                      size="xs"
                      variant="default"
                      onClick={() =>
                        void api
                          .testWebhook(w.name)
                          .then(() =>
                            notifications.show({
                              color: 'teal',
                              title: 'Test alert delivered',
                              message: w.name,
                            }),
                          )
                          .catch((err) => notifyError(`Test alert to ${w.name} failed`, err))
                      }
                    >
                      Test
                    </Button>
                    <Button
                      size="xs"
                      color="red"
                      variant="subtle"
                      onClick={() =>
                        void api
                          .deleteWebhook(w.name)
                          .then(loadSectionData)
                          .catch((err) => notifyError('Delete failed', err))
                      }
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
                <Group justify="space-between">
                  <Text fw={700} size="md">
                    Launcher health (last 10 seconds)
                  </Text>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="default"
                      leftSection={<RefreshCw size={14} />}
                      onClick={() => void loadSectionData()}
                    >
                      Refresh
                    </Button>
                    <Button
                      size="xs"
                      component="a"
                      href="/neosco-launcher/metrics"
                      target="_blank"
                      rel="noreferrer"
                      variant="default"
                    >
                      Prometheus /metrics
                    </Button>
                  </Group>
                </Group>
                {obsLive ? (
                  <>
                    <Group gap="md" wrap="wrap">
                      <Badge size="lg" variant="light">
                        {obsLive.requestRateRps.toFixed(1)} req/s
                      </Badge>
                      <Badge size="lg" variant="light" color="red">
                        {obsLive.errorRateRps.toFixed(2)} errors/s
                      </Badge>
                      <Badge size="lg" variant="light" color="grape">
                        {obsLive.avgLatencyMs.toFixed(1)} ms avg
                      </Badge>
                      <Badge size="lg" variant="light">
                        In-flight: {obsLive.inFlightOperations}
                      </Badge>
                      <Badge size="lg" variant="light" color="cyan">
                        Disk free: {obsLive.diskFreePercent.toFixed(1)}% (
                        {formatBytes(obsLive.diskFreeBytes)})
                      </Badge>
                    </Group>
                    <Text size="xs" c="dimmed" className="ocean-mono">
                      Launcher: CPU {obsLive.launcherCpuPercent.toFixed(1)}% · RSS{' '}
                      {formatBytes(obsLive.launcherRssBytes)} · threads {obsLive.launcherThreads} ·
                      open files {obsLive.launcherOpenFds} · async tasks{' '}
                      {obsLive.tokioAliveTasks} · exporter{' '}
                      {obsLive.exporterStatus?.state ?? 'unknown'}
                    </Text>
                    {obsLive.perAppLive.length > 0 ? (
                      <Table striped withTableBorder>
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>App</Table.Th>
                            <Table.Th>State</Table.Th>
                            <Table.Th>req/s</Table.Th>
                            <Table.Th>err/s</Table.Th>
                            <Table.Th>Latency</Table.Th>
                            <Table.Th>CPU</Table.Th>
                            <Table.Th>Memory</Table.Th>
                            <Table.Th>Restarts</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {obsLive.perAppLive.map((a) => (
                            <Table.Tr key={`${a.env}/${a.app}`}>
                              <Table.Td>
                                {a.env}/{a.app}
                              </Table.Td>
                              <Table.Td>{a.state}</Table.Td>
                              <Table.Td className="tabular-nums">
                                {a.requestRateRps.toFixed(1)}
                              </Table.Td>
                              <Table.Td className="tabular-nums">
                                {a.errorRateRps.toFixed(2)}
                              </Table.Td>
                              <Table.Td className="tabular-nums">
                                {a.avgLatencyMs.toFixed(1)} ms
                              </Table.Td>
                              <Table.Td className="tabular-nums">
                                {a.cpuPercent.toFixed(1)}%
                              </Table.Td>
                              <Table.Td className="tabular-nums">
                                {formatBytes(a.rssBytes)}
                              </Table.Td>
                              <Table.Td className="tabular-nums">{a.restarts}</Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    ) : (
                      <Text size="xs" c="dimmed">
                        No managed apps are running.
                      </Text>
                    )}
                  </>
                ) : (
                  <Text size="xs" c="dimmed">
                    Loading…
                  </Text>
                )}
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
                <Group grow={!isNarrowViewport}>
                  <TextInput
                    label="Service name"
                    value={otelServiceName}
                    onChange={(e) => setOtelServiceName(e.currentTarget.value)}
                  />
                  <NumberInput
                    label="Trace sampling (0–1)"
                    description="1 = every request, 0.1 = one in ten"
                    min={0}
                    max={1}
                    step={0.05}
                    decimalScale={2}
                    value={otelSampler}
                    onChange={(v) => setOtelSampler(typeof v === 'number' ? v : 1)}
                  />
                </Group>
                <Switch
                  label="Pass OTEL_* settings to managed apps so they export to the same collector"
                  checked={otelInjectEnv}
                  onChange={(e) => setOtelInjectEnv(e.currentTarget.checked)}
                />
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
                      if (otelEnabled && !otelEndpoint.trim()) {
                        notifications.show({
                          color: 'red',
                          title: 'Endpoint required',
                          message: 'Enter the OTLP collector URL to enable export.',
                        });
                        return;
                      }
                      // Read-only projections are not settings; everything else is sent back.
                      const { headerKeys: _hk, tlsCaPemSet: _tc, ...stored } = otelLoaded;
                      void _hk;
                      void _tc;
                      void api
                        .putObservability({
                          ...stored,
                          enabled: otelEnabled,
                          endpoint: otelEndpoint.trim(),
                          protocol: otelProtocol,
                          serviceName: otelServiceName.trim() || 'neosco-launcher',
                          tracesSamplerArg: otelSampler,
                          injectAppEnv: otelInjectEnv,
                          ...(headers ? { headers } : {}),
                        })
                        .then((res) => {
                          setOtelHeadersJson('');
                          const otel = (res.otel as Record<string, unknown> | undefined) ?? {};
                          setOtelLoaded(otel);
                          const st = (res.exporterStatus as { state?: string; error?: string })
                            ?.state;
                          notifications.show({
                            color: st === 'error' ? 'red' : 'teal',
                            title: 'OTLP settings applied',
                            message: `Exporter: ${st ?? 'unknown'}`,
                          });
                        })
                        .catch((err) => notifyError('OTLP settings not saved', err));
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
                <>
                  <Group gap="xs">
                    <Badge color={doctor.ok ? 'teal' : 'red'}>
                      {doctor.ok ? 'All checks passed' : 'Problems found'}
                    </Badge>
                    <Text size="xs" c="dimmed" className="ocean-mono">
                      v{doctor.version} · auth {doctor.authMode} · TLS{' '}
                      {doctor.tlsActive ? 'on' : 'off'} · {doctor.dataDir}
                    </Text>
                  </Group>
                  <Table withTableBorder>
                    <Table.Tbody>
                      {(doctor.checks ?? []).map((c) => {
                        const { name, ok, message, ...rest } = c;
                        const extra = Object.entries(rest)
                          .filter(([, v]) => v !== null && v !== undefined)
                          .map(([k, v]) =>
                            /bytes/i.test(k) && typeof v === 'number'
                              ? `${k}: ${formatBytes(v)}`
                              : typeof v === 'number' && /percent/i.test(k)
                                ? `${k}: ${v.toFixed(1)}%`
                                : `${k}: ${String(v)}`,
                          )
                          .join(' · ');
                        return (
                          <Table.Tr key={name}>
                            <Table.Td w={28}>
                              <Badge size="xs" color={ok ? 'teal' : 'red'}>
                                {ok ? 'OK' : 'FAIL'}
                              </Badge>
                            </Table.Td>
                            <Table.Td className="ocean-mono">{name}</Table.Td>
                            <Table.Td>
                              <Text size="xs">{message ?? extra}</Text>
                              {message && extra ? (
                                <Text size="xs" c="dimmed">
                                  {extra}
                                </Text>
                              ) : null}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                      {(doctor.backupTools ?? []).map((t) => (
                        <Table.Tr key={`tool-${t.tool}`}>
                          <Table.Td>
                            <Badge size="xs" color={t.available ? 'teal' : 'gray'}>
                              {t.available ? 'OK' : 'MISSING'}
                            </Badge>
                          </Table.Td>
                          <Table.Td className="ocean-mono">{t.tool}</Table.Td>
                          <Table.Td>
                            <Text size="xs">
                              {t.available
                                ? (t.resolvedPath ?? t.configuredCommand)
                                : `Not found — needed only for ${t.provider ?? 'this database'} backups. Install it or set ${t.envVar ?? 'its override variable'}.`}
                            </Text>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </>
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
                  notifications.show({
                    color: 'red',
                    title: 'Missing fields',
                    message: 'Name, URL and the remote launcher’s relay token are required.',
                  });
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
                    notifications.show({
                      color: 'teal',
                      title: 'Node linked',
                      message: 'Use Test to check the connection.',
                    });
                    return loadSectionData();
                  })
                  .catch((err) => notifyError('Node not linked', err));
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
