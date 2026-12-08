import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setMockViewportWidth } from './test/setup';

function setupToolsFetchMock() {
  const calls: Array<{ url: string; method: string; body?: string }> = [];

  const mockFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === 'string' ? input : input.toString();
    const url = rawUrl.replace(/^https?:\/\/[^/]+/, '');
    const method = (init?.method ?? 'GET').toUpperCase();
    const body = typeof init?.body === 'string' ? init.body : undefined;
    calls.push({ url, method, body });

    const jsonResp = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.endsWith('/auth/session')) {
      return jsonResp({
        authMode: 'password',
        setupRequired: false,
        authenticated: true,
        authMethod: 'cookie',
        actor: 'admin',
        totpEnabled: false,
        launcherVersion: '0.1.0',
        tlsActive: false,
        publicAdminUi: false,
      });
    }
    if (url.endsWith('/auth/2fa')) {
      return jsonResp({ enabled: false, recoveryCodesRemaining: 0 });
    }
    if (url.endsWith('/environments')) {
      return jsonResp([]);
    }
    if (url.endsWith('/fleet/nodes')) {
      return jsonResp([
        {
          id: 'n1',
          displayName: 'Client East',
          groupName: 'Prod',
          tags: ['us-east'],
          url: 'https://east.example.com',
          hasCustomCa: false,
          allowInsecureHttp: false,
          tokenSet: true,
          createdAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'n2',
          displayName: 'Client West',
          groupName: 'Prod',
          tags: ['us-west'],
          url: 'https://west.example.com',
          hasCustomCa: false,
          allowInsecureHttp: false,
          tokenSet: true,
          createdAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:00Z',
        },
      ]);
    }
    if (url.includes('/fleet/overview')) {
      return jsonResp({
        generatedAt: '2026-01-01T00:00:00Z',
        nodes: [
          {
            nodeId: 'n1',
            displayName: 'Client East',
            tags: ['us-east'],
            url: 'https://east.example.com',
            online: true,
            launcherVersion: '0.1.0',
            availableUpdate: '0.2.0',
            runningApps: 3,
            unhealthyApps: 0,
            crashLoopApps: 0,
            diskFreePercent: 72.5,
            activeMaintenance: 0,
            activeBans: 1,
            checkedAt: '2026-01-01T00:00:00Z',
          },
          {
            nodeId: 'n2',
            displayName: 'Client West',
            tags: ['us-west'],
            url: 'https://west.example.com',
            online: true,
            launcherVersion: '0.1.0',
            availableUpdate: '0.2.0',
            runningApps: 2,
            unhealthyApps: 0,
            crashLoopApps: 0,
            diskFreePercent: 65.0,
            activeMaintenance: 0,
            activeBans: 0,
            checkedAt: '2026-01-01T00:00:00Z',
          },
        ],
      });
    }
    if (url.endsWith('/fleet/updates/apply') && method === 'POST') {
      return jsonResp({
        results: [
          { nodeId: 'n1', ok: true, message: 'updated' },
          { nodeId: 'n2', ok: true, message: 'updated' },
        ],
      });
    }
    if (url.endsWith('/relay/config')) {
      return jsonResp({ relayEnabled: true, relayIpAllowlist: ['203.0.113.0/24'] });
    }
    if (url.endsWith('/relay/token') && method === 'GET') {
      return jsonResp({ tokenSet: false, createdAt: null });
    }
    if (url.endsWith('/relay/token') && method === 'POST') {
      return jsonResp({
        token: 'neosco_relay_one_time_secret_xyz',
        createdAt: '2026-01-01T00:00:00Z',
      });
    }
    if (url.endsWith('/security')) {
      return jsonResp({
        trustedProxies: ['10.0.0.0/8'],
        requireTrustedProxy: true,
        alwaysAllowCidrs: ['192.0.2.0/24'],
        stageOrder: [
          'geoip',
          'ip_rules',
          'rate_limit',
          'maintenance',
          'path_deny',
          'hardening_waf',
        ],
        wafMode: 'block',
        crowdsec: { enabled: false, lapiUrl: '', apiKeySet: false },
      });
    }
    if (url.endsWith('/security/rules')) {
      return jsonResp([]);
    }
    if (url.endsWith('/security/bans') && method === 'GET') {
      return jsonResp([
        {
          id: 'ban-1',
          cidr: '203.0.113.99/32',
          source: 'auto_ban',
          reason: 'Repeated WAF SQLi attempts',
          expiresAt: '2026-01-02T00:00:00Z',
          hits: 14,
          createdAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:00Z',
        },
      ]);
    }
    if (url.includes('/security/bans?id=ban-1') && method === 'DELETE') {
      return jsonResp({ deleted: true });
    }
    if (url.includes('/security/events')) {
      return jsonResp({ events: [] });
    }
    if (url.endsWith('/drivers')) {
      // Shape captured from a running engine (GET and POST both wrap the status in `oracle`).
      const oracle = {
        driver: 'oracle',
        platform: 'linux-x86_64',
        installDir: '/var/lib/neosco/drivers/oracle',
        installed: method === 'POST',
        compiledWithOdpi: false,
        catalogEntry: {
          platform: 'linux-x86_64',
          version: '23.6.0.24.10',
          filename: 'instantclient-basiclite-linux.x64-23.6.0.24.10.zip',
          downloadUrl: 'https://download.oracle.com/x.zip',
          sha256: 'e45d1d5bce76262ec3220c45ab465c16757ec508d7f9c9a6da94ba329c1d4d68',
        },
        ...(method === 'POST'
          ? { detectedLibraryPath: '/var/lib/neosco/drivers/oracle/libclntsh.so' }
          : {}),
      };
      return jsonResp({ oracle, backupTools: [] });
    }

    return jsonResp({});
  });

  vi.stubGlobal('fetch', mockFn);
  return { calls };
}

describe('Neosco Launcher Tools Workspace', () => {
  beforeEach(() => {
    setMockViewportWidth(1440);
    window.history.replaceState({}, '', '/neosco-launcher/tools');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('supports Fleet Overview bulk updates and one-time Relay Token generation', async () => {
    const { calls } = setupToolsFetchMock();
    render(<App />);

    expect(await screen.findByText('Fleet Overview')).toBeInTheDocument();
    expect(await screen.findByText('Client East')).toBeInTheDocument();
    expect(screen.getByText('Client West')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Client East' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Client West' }));
    fireEvent.click(
      screen.getByRole('button', { name: /Update selected launchers \(2\)/i }),
    );

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.url.endsWith('/fleet/updates/apply') &&
            c.method === 'POST' &&
            c.body === '{"nodeIds":["n1","n2"]}',
        ),
      ).toBe(true);
    });

    // Generate one-time Relay Token
    fireEvent.click(screen.getByRole('button', { name: /Generate Relay Token/i }));
    expect(
      await screen.findByText('Copy Relay Token Now (Shown Once)'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('neosco_relay_one_time_secret_xyz'),
    ).toBeInTheDocument();
  });

  it('supports Unified Blocklist Unban and Oracle Driver installation in Tools', async () => {
    const { calls } = setupToolsFetchMock();
    render(<App />);

    await screen.findByTestId('tools-view');
    fireEvent.click(screen.getByText('SecOps & Security'));

    expect(await screen.findByText('203.0.113.99/32')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Unban' }));

    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.url.includes('/security/bans?id=ban-1') && c.method === 'DELETE',
        ),
      ).toBe(true);
    });

    // Database Drivers
    fireEvent.click(screen.getByText('Database Drivers'));
    expect(
      await screen.findByText(/Oracle Instant Client Driver Status/i),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: /Download and install/i }),
    );
    await waitFor(() => {
      expect(
        calls.some((c) => c.url.endsWith('/drivers') && c.method === 'POST'),
      ).toBe(true);
    });
    // The wrapped POST response is unwrapped: status flips to Installed.
    expect(await screen.findByText('Installed')).toBeInTheDocument();
    expect(screen.getByText(/Oracle queries are not available in this build/)).toBeInTheDocument();
  });
});
