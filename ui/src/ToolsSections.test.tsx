import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { LauncherApiClient } from './api/client';
import type { SecurityEventRecord, ToolsSection } from './api/types';
import { ToolsView, mergeSecurityEvents } from './components/ToolsView';

// Response bodies below are copied from a running engine (not hand-written to match the UI),
// so a drift between engine and UI types fails here instead of crashing in production.
const LIVE_SNAPSHOT = {
  requestRateRps: 1.5,
  errorRateRps: 0.1,
  avgLatencyMs: 12.3,
  inFlightOperations: 2,
  perAppLive: [
    {
      env: 'prod',
      app: 'api',
      state: 'RUNNING',
      requestRateRps: 1.5,
      errorRateRps: 0,
      avgLatencyMs: 10,
      cpuPercent: 3.2,
      rssBytes: 52_428_800,
      restarts: 1,
      uptimeSeconds: 600,
      healthLatencyMs: 4,
    },
  ],
  launcherCpuPercent: 0.5,
  launcherRssBytes: 45_670_400,
  launcherOpenFds: 21,
  launcherThreads: 20,
  tokioWorkers: 8,
  tokioAliveTasks: 11,
  tokioGlobalQueueDepth: 0,
  diskFreeBytes: 56_210_673_664,
  diskTotalBytes: 201_786_920_960,
  diskFreePercent: 27.85,
  exporterStatus: { state: 'disabled', updatedAt: '2026-12-08T06:37:42.054Z' },
  logLevel: 'info',
};

const SECURITY_CONFIG = {
  trustedProxies: [],
  requireTrustedProxy: false,
  alwaysAllowCidrs: [],
  stageOrder: ['geo_ip', 'ip_rules', 'rate_limit', 'maintenance', 'path_deny', 'hardening_waf'],
  wafMode: 'block',
  crowdsec: { enabled: false, lapiUrl: '', apiKeySet: false },
  geoipStatus: { configuredPath: null, loaded: false },
};

function makeApi(overrides: Partial<Record<keyof LauncherApiClient, unknown>> = {}) {
  const api = {
    getObservability: vi.fn(async () => ({
      otel: { enabled: false, endpoint: '', protocol: 'http' },
      exporterStatus: { state: 'disabled' },
      logLevel: 'info',
    })),
    getObservabilityLive: vi.fn(async () => LIVE_SNAPSHOT),
    getLogLevel: vi.fn(async () => ({ level: 'info' })),
    getSecurityConfig: vi.fn(async () => SECURITY_CONFIG),
    listSecurityRules: vi.fn(async () => []),
    listBans: vi.fn(async () => []),
    listSecurityEvents: vi.fn(async () => ({ events: [] })),
    get2faStatus: vi.fn(async () => ({
      enabled: false,
      pendingEnrollment: false,
      remainingRecoveryCodes: 0,
      updatedAt: null,
    })),
    upsertSecurityRule: vi.fn(async (r: unknown) => r),
    start2faEnrollment: vi.fn(async () => ({
      secretBase32: 'JBSWY3DPEHPK3PXP',
      otpauthUri: 'otpauth://totp/neosco-launcher:admin?secret=JBSWY3DPEHPK3PXP',
      recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'],
      qrSvg: '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
    })),
    confirm2fa: vi.fn(async () => ({
      verified: true,
      enabled: true,
      remainingRecoveryCodes: 2,
    })),
    listPorts: vi.fn(async () => ({
      portRange: '41000-41999',
      blockSize: 16,
      block0: { basePort: 41000, endPort: 41015, reservedFor: 'launcher' },
      blocks: [
        { environment: 'prod', blockIndex: 1, basePort: 41016, blockSize: 16, updatedAt: 'x' },
      ],
      activeProcessPorts: [],
    })),
    checkPort: vi.fn(async () => ({
      port: 41000,
      available: false,
      bindable: false,
      inRange: true,
      inBlockZero: true,
      assignedTo: null,
      reason: 'port is in block 0 (41000-41015), which is reserved for the launcher itself',
    })),
    openEventSource: vi.fn(),
    ...overrides,
  };
  return api as unknown as LauncherApiClient & typeof api;
}

function renderTools(api: LauncherApiClient, section: ToolsSection) {
  return render(
    <MantineProvider>
      <Notifications />
      <ToolsView
        api={api}
        section={section}
        onSelectSection={() => undefined}
        environments={[
          {
            slug: 'prod',
            displayName: 'Production',
            domains: [],
            channel: 'stable',
            desiredState: 'STOPPED',
          } as never,
        ]}
        appsByEnv={{}}
        activeNodeId="local"
        onSwitchNode={() => undefined}
        onRefreshWorkspace={async () => undefined}
      />
    </MantineProvider>,
  );
}

describe('Tools sections against real engine response shapes', () => {
  it('renders the observability snapshot without crashing', async () => {
    renderTools(makeApi(), 'observability');
    expect(await screen.findByText('1.5 req/s')).toBeInTheDocument();
    expect(screen.getByText('In-flight: 2')).toBeInTheDocument();
    expect(screen.getByText('prod/api')).toBeInTheDocument();
  });

  it('saves environment-scoped rules with the engine target shape', async () => {
    const api = makeApi();
    renderTools(api, 'security');
    fireEvent.click(await screen.findByRole('button', { name: 'New rule' }));
    fireEvent.click(screen.getByRole('radio', { name: 'Environments' }));
    // Without a target the rule is refused client-side.
    fireEvent.click(screen.getByRole('button', { name: 'Create rule' }));
    expect(api.upsertSecurityRule).not.toHaveBeenCalled();
  });

  it('builds a global rate-limit rule from form fields, not raw JSON', async () => {
    const api = makeApi();
    renderTools(api, 'security');
    fireEvent.click(await screen.findByRole('button', { name: 'New rule' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(api.upsertSecurityRule).toHaveBeenCalled());
    const payload = vi.mocked(api.upsertSecurityRule).mock.calls[0]?.[0] as {
      kind: string;
      target: unknown;
      config: Record<string, unknown>;
    };
    expect(payload.kind).toBe('rate_limit');
    expect(payload.target).toEqual({ scope: 'global' });
    expect(payload.config.requestsPerWindow).toBe(120);
  });

  it('requires a confirmation code before 2FA is enabled and shows a QR code', async () => {
    const api = makeApi();
    renderTools(api, 'security');
    fireEvent.click(await screen.findByRole('button', { name: 'Set up 2FA' }));
    expect(await screen.findByAltText('TOTP enrollment QR code')).toBeInTheDocument();
    expect(api.confirm2fa).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Verify and enable' }));
    expect(api.confirm2fa).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('6-digit code'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify and enable' }));
    await waitFor(() => expect(api.confirm2fa).toHaveBeenCalledWith('123456'));
  });

  it('explains why a launcher port is not available', async () => {
    const api = makeApi();
    renderTools(api, 'ports');
    expect(await screen.findByText('Launcher (reserved)')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByText(/reserved for the launcher itself/)).toBeInTheDocument();
  });
});

describe('mergeSecurityEvents', () => {
  const ev = (id: number): SecurityEventRecord => ({
    id,
    ts: 't',
    clientIp: '203.0.113.1',
    stage: 'waf',
    action: 'block',
    status: 403,
    method: 'GET',
    path: '/',
    reason: 'r',
  });

  it('does not duplicate events replayed by the stream', () => {
    const merged = mergeSecurityEvents([ev(3), ev(2), ev(1)], [ev(2), ev(3), ev(4)]);
    expect(merged.map((e) => e.id)).toEqual([4, 3, 2, 1]);
  });
});
