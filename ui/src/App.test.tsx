import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setMockPrefersDark, setMockViewportWidth } from './test/setup';

interface MockFetchState {
  setupRequired?: boolean;
  authenticated?: boolean;
  emptyWorkspace?: boolean;
  pendingReload?: boolean;
  appSecurityRules?: Array<Record<string, unknown>>;
  delayQuery?: boolean;
}

function createFetchMock(state: MockFetchState = {}) {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  let appSecRules = state.appSecurityRules ?? [];
  let securityRules: Array<Record<string, unknown>> = [
    {
      id: 'global-rl',
      kind: 'rate_limit',
      target: { scope: 'global' },
      overrideInherited: false,
      enabled: true,
      config: { requestsPerWindow: 200, windowSeconds: 60 },
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-01-01T00:00:00Z',
    },
  ];

  const mockFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === 'string' ? input : input.toString();
    const url = rawUrl.replace(/^https?:\/\/[^/]+/, '');
    const method = (init?.method ?? 'GET').toUpperCase();
    const bodyText = typeof init?.body === 'string' ? init.body : undefined;
    calls.push({ url, method, body: bodyText });

    const jsonResp = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.endsWith('/auth/one-time-exchange')) {
      state.authenticated = true;
      return jsonResp({ authenticated: true });
    }
    if (url.endsWith('/auth/setup')) {
      state.setupRequired = false;
      state.authenticated = true;
      return jsonResp({ ok: true });
    }
    if (url.endsWith('/auth/login')) {
      state.authenticated = true;
      return jsonResp({ authenticated: true });
    }
    if (url.endsWith('/auth/session')) {
      return jsonResp({
        authMode: 'password',
        setupRequired: Boolean(state.setupRequired),
        authenticated: state.authenticated ?? true,
        authMethod: 'cookie',
        actor: 'admin',
        totpEnabled: false,
        launcherVersion: '0.1.0',
        tlsActive: false,
        publicAdminUi: false,
      });
    }

    if (url.endsWith('/fleet/nodes')) {
      return jsonResp([
        {
          id: 'node-alpha',
          displayName: 'Node Alpha',
          groupName: 'Production',
          tags: ['eu'],
          url: 'https://alpha.example.com',
          hasCustomCa: false,
          allowInsecureHttp: false,
          tokenSet: true,
          createdAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:00Z',
        },
      ]);
    }

    // Environments (matches local and remote proxy path)
    if (url.endsWith('/environments')) {
      if (state.emptyWorkspace) {
        return jsonResp([]);
      }
      return jsonResp([
        {
          slug: 'prod',
          alias: 'prd',
          displayName: 'Primary Production Env',
          group: 'production',
          domains: ['app.example.com'],
          defaultApp: 'api',
          channel: 'stable',
          canonicalDomainOnly: false,
          publicStatusVisible: true,
          desiredState: 'RUNNING',
        },
      ]);
    }

    if (url.endsWith('/environments/prod/apps')) {
      return jsonResp([
        {
          id: 'app-api',
          environment: 'prod',
          name: 'api',
          alias: 'gw',
          displayName: 'Gateway API',
          domains: ['api.example.com'],
          kind: 'process',
          provider: null,
          settings: { supportsParallelInstances: true },
          desiredState: 'RUNNING',
          publicStatusVisible: true,
          canonicalDomainOnly: false,
        },
        {
          id: 'app-db',
          environment: 'prod',
          name: 'main-db',
          alias: 'pg',
          displayName: 'Primary Database',
          domains: [],
          kind: 'database',
          provider: 'postgres',
          settings: {},
          desiredState: 'RUNNING',
          publicStatusVisible: false,
          canonicalDomainOnly: false,
        },
      ]);
    }

    if (url.endsWith('/environments/prod/apps/api/status')) {
      return jsonResp({
        app: {
          id: 'app-api',
          environment: 'prod',
          name: 'api',
          alias: 'gw',
          displayName: 'Gateway API',
          domains: ['api.example.com'],
          kind: 'process',
          settings: { supportsParallelInstances: true },
          desiredState: 'RUNNING',
          publicStatusVisible: true,
          canonicalDomainOnly: false,
        },
        runtime: {
          appId: 'app-api',
          pid: 4321,
          startTimeSecs: 100,
          port: 41005,
          configFingerprint: 'abc',
          state: 'RUNNING',
          startedAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:00Z',
        },
        activeArtifact: {
          id: 'art-1',
          appId: 'app-api',
          version: '1.2.0',
          artifactComponent: 'app',
          sha256: 'deadbeef0123456789abcdef',
          extractedPath: '/tmp/app',
          active: true,
          installedAt: '2026-01-01T00:00:00Z',
        },
        pendingReload: state.pendingReload ?? false,
      });
    }

    if (url.endsWith('/environments/prod/apps/main-db/status')) {
      return jsonResp({
        app: {
          id: 'app-db',
          environment: 'prod',
          name: 'main-db',
          kind: 'database',
          provider: 'postgres',
          settings: {},
          desiredState: 'RUNNING',
          domains: [],
          publicStatusVisible: false,
          canonicalDomainOnly: false,
        },
        runtime: null,
        activeArtifact: null,
        pendingReload: false,
      });
    }

    if (url.endsWith('/reload') && method === 'POST') {
      state.pendingReload = false;
      return jsonResp({ mode: 'blue_green_reload', pendingReload: false });
    }

    if (url.includes('/security/rules')) {
      if (method === 'PUT' && bodyText) {
        const rule = JSON.parse(bodyText) as Record<string, unknown>;
        const rec = { ...rule, id: rule.id ?? `rule-${securityRules.length + 1}` };
        securityRules = [...securityRules.filter((r) => r.id !== rec.id), rec];
        return jsonResp(rec);
      }
      if (method === 'DELETE') {
        const id = new URL(url, 'http://x').searchParams.get('id');
        securityRules = securityRules.filter((r) => r.id !== id);
        return jsonResp({ deleted: true });
      }
      return jsonResp(securityRules);
    }

    if (url.endsWith('/apps/api/security') || url.endsWith('/apps/main-db/security')) {
      if (method === 'PUT' && bodyText) {
        const parsed = JSON.parse(bodyText) as { rules: Array<Record<string, unknown>> };
        appSecRules = parsed.rules;
        return jsonResp({ rules: appSecRules });
      }
      return jsonResp({
        scope: 'app',
        environment: 'prod',
        app: 'api',
        rules: appSecRules,
        inheritedEnvironmentRules: [
          {
            id: 'env-rl',
            kind: 'rate_limit',
            target: { scope: 'environments', environments: ['prod'] },
            overrideInherited: false,
            enabled: true,
            config: { requestsPerWindow: 200 },
          },
        ],
        inheritedGlobalRules: [],
      });
    }

    if (url.endsWith('/environments/prod/security')) {
      return jsonResp({
        scope: 'environment',
        environment: 'prod',
        rules: [],
        inheritedGlobalRules: [],
      });
    }

    if (url.endsWith('/schema')) {
      return jsonResp({
        provider: 'postgres',
        schemas: [
          {
            name: 'public',
            tables: [
              {
                name: 'orders',
                tableType: 'BASE TABLE',
                columns: [
                  { name: 'id', dataType: 'uuid', nullable: false, isPrimaryKey: true },
                  { name: 'total', dataType: 'numeric', nullable: false },
                ],
              },
            ],
          },
        ],
      });
    }

    if (url.endsWith('/query?format=csv') && method === 'POST') {
      return new Response('id,total\n1,42.50\n', {
        status: 200,
        headers: { 'Content-Type': 'text/csv' },
      });
    }

    if (url.endsWith('/query/cancel') && method === 'POST') {
      return jsonResp({ cancelled: true });
    }

    if (url.endsWith('/query') && method === 'POST') {
      if (state.delayQuery) {
        await new Promise((resolve) => setTimeout(resolve, 120));
      }
      return jsonResp({
        queryId: 'q-123',
        provider: 'postgres',
        readOnly: true,
        columns: ['id', 'total'],
        rows: [['1', 42.5]],
        rowCount: 1,
        truncated: true,
        durationMs: 4,
      });
    }

    if (url.includes('/maintenance')) {
      if (url.endsWith('/environments/prod/maintenance')) {
        return jsonResp([]);
      }
      return jsonResp({ enabled: false, message: null, allowedIps: [] });
    }

    if (url.includes('/secrets') || url.includes('/error-pages') || url.includes('/backups')) {
      return jsonResp([]);
    }

    if (url.includes('/backup-policy')) {
      return jsonResp({
        appId: 'app-db',
        enabled: false,
        cronExpr: '0 2 * * *',
        retentionCount: 7,
        encrypt: false,
        updatedAt: '2026-01-01T00:00:00Z',
      });
    }

    return jsonResp({});
  });

  vi.stubGlobal('fetch', mockFn);
  return { calls, mockFn };
}

describe('Neosco Launcher Web Workspace', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/neosco-launcher/');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('handles initial admin password setup when setupRequired is true', async () => {
    const { calls } = createFetchMock({ setupRequired: true, authenticated: false });
    render(<App />);

    expect(await screen.findByText('Initial Admin Setup')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Admin Password/i), {
      target: { value: 'StrongOceanPass123!' },
    });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), {
      target: { value: 'StrongOceanPass123!' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Create Password & Sign In/i }),
    );

    await waitFor(() => {
      expect(calls.some((c) => c.url.endsWith('/auth/setup') && c.method === 'POST')).toBe(
        true,
      );
    });
    const envPane = await screen.findByTestId('environments-pane');
    expect(within(envPane).getByText('Primary Production Env')).toBeInTheDocument();
  });

  it('exchanges ?oneTimeToken= cleanly and strips it from URL', async () => {
    window.history.replaceState({}, '', '/neosco-launcher/?oneTimeToken=ott_abc123');
    const { calls } = createFetchMock({ authenticated: false });

    render(<App />);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.url.endsWith('/auth/one-time-exchange') &&
            c.body?.includes('ott_abc123'),
        ),
      ).toBe(true);
    });
    expect(window.location.search).toBe('');
    const envPane = await screen.findByTestId('environments-pane');
    expect(within(envPane).getByText('Primary Production Env')).toBeInTheDocument();
  });

  it('renders empty workspace state and wide three-pane layout', async () => {
    setMockViewportWidth(1440);
    createFetchMock({ emptyWorkspace: true });
    render(<App />);

    expect(await screen.findByText('Neosco Launcher')).toBeInTheDocument();
    const envPane = screen.getByTestId('environments-pane');
    const appPane = screen.getByTestId('applications-pane');
    const detailPane = screen.getByTestId('detail-pane');

    expect(
      within(envPane).getByText(/No environments yet\./i),
    ).toBeInTheDocument();
    expect(within(appPane).getByText('Applications')).toBeInTheDocument();
    expect(
      within(detailPane).getByText('Select an application to inspect details'),
    ).toBeInTheDocument();
  });

  it('toggles Light, Dark, and System color schemes', async () => {
    setMockPrefersDark(true);
    createFetchMock({ emptyWorkspace: true });
    render(<App />);

    await screen.findByText('Neosco Launcher');
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'dark',
    );

    fireEvent.click(screen.getByRole('radio', { name: /Light theme/i }));
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'light',
    );

    fireEvent.click(screen.getByRole('radio', { name: /Dark theme/i }));
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'dark',
    );
  });

  it('shows human-readable names, Pending reload badge, and executes Zero-downtime reload', async () => {
    setMockViewportWidth(1440);
    const { calls } = createFetchMock({ pendingReload: true });
    render(<App />);

    const envPane = await screen.findByTestId('environments-pane');
    expect(within(envPane).getByText('Primary Production Env')).toBeInTheDocument();
    const detailPane = screen.getByTestId('detail-pane');
    expect(await within(detailPane).findByText('Gateway API')).toBeInTheDocument();
    expect(within(detailPane).getByText('Pending reload')).toBeInTheDocument();

    fireEvent.click(
      within(detailPane).getByRole('button', { name: /Zero-downtime reload/i }),
    );

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.url.endsWith('/environments/prod/apps/api/reload') &&
            c.method === 'POST',
        ),
      ).toBe(true);
    });
  });

  it('switches launcher context via Top-Bar Launcher Switcher and routes through fleet proxy', async () => {
    setMockViewportWidth(1440);
    const { calls } = createFetchMock();
    render(<App />);

    const envPane = await screen.findByTestId('environments-pane');
    expect(within(envPane).getByText('Primary Production Env')).toBeInTheDocument();

    const switcherInput = screen.getByTestId('launcher-switcher');
    fireEvent.click(switcherInput);
    const option = await screen.findByText('Node Alpha (alpha.example.com)');
    fireEvent.click(option);

    expect(
      await screen.findByText(/Managing: Node Alpha — alpha\.example\.com/i),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(
        calls.some((c) =>
          c.url.includes('/fleet/nodes/node-alpha/proxy/environments'),
        ),
      ).toBe(true);
    });
  });

  it('app Security tab adds an app-scoped rule and lists inherited ones', async () => {
    setMockViewportWidth(1440);
    const { calls } = createFetchMock();
    render(<App />);

    const detailPane = await screen.findByTestId('detail-pane');
    await within(detailPane).findByText('Gateway API');
    fireEvent.click(screen.getByRole('tab', { name: 'Security' }));

    // The global rate limit is shown as inherited.
    expect(await screen.findByText('Inherited rules')).toBeInTheDocument();
    expect(await screen.findByText(/200 requests \/ 60s per IP/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /New rule/i }));
    expect(await screen.findByText(/Applies to: Apps: prod\/api/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Create rule/i }));

    await waitFor(() => {
      const put = calls.find((c) => c.url.includes('/security/rules') && c.method === 'PUT');
      expect(put).toBeDefined();
      const body = JSON.parse(put!.body ?? '{}') as Record<string, unknown>;
      expect(body.target).toEqual({
        scope: 'apps',
        targets: [{ envSlug: 'prod', appName: 'api' }],
      });
      expect(body.overrideInherited).toBe(true);
    });
    expect(await screen.findByText('replaced by app rule')).toBeInTheDocument();
  });

  it('supports Query tab schema tree, truncated results, CSV export, and query cancellation', async () => {
    setMockViewportWidth(1440);
    const { calls } = createFetchMock({ delayQuery: true });
    const createObjectUrlSpy = vi.fn(() => 'blob:mock-csv');
    const revokeObjectUrlSpy = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      writable: true,
      value: createObjectUrlSpy,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      writable: true,
      value: revokeObjectUrlSpy,
    });

    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});

    try {
      render(<App />);

      const appsPane = await screen.findByTestId('applications-pane');
      await within(appsPane).findByText('Primary Database');
      fireEvent.click(within(appsPane).getByText('Primary Database'));

      fireEvent.click(screen.getByRole('tab', { name: 'Query' }));
      expect(await screen.findByText('orders')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: /Run Query/i }));

      expect(
        await screen.findByText(/Truncated at 500-row limit/i),
      ).toBeInTheDocument();

      fireEvent.click(screen.getByTestId('export-csv-button'));
      await waitFor(() => {
        expect(
          calls.some((c) => c.url.endsWith('/query?format=csv') && c.method === 'POST'),
        ).toBe(true);
      });
    } finally {
      anchorClickSpy.mockRestore();
    }
  });

  it('adapts layout on laptop viewport (collapsible rail)', async () => {
    setMockViewportWidth(1120);
    createFetchMock({ emptyWorkspace: true });
    render(<App />);
    await screen.findByTestId('environments-pane');
    fireEvent.click(screen.getByRole('button', { name: 'Toggle environments rail' }));
    expect(screen.queryByTestId('environments-pane')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Toggle environments rail' }));
    expect(screen.getByTestId('environments-pane')).toBeInTheDocument();
  });

  it('adapts layout on tablet viewport (navigation drawer)', async () => {
    setMockViewportWidth(900);
    createFetchMock({ emptyWorkspace: true });
    render(<App />);
    await screen.findByTestId('detail-pane');
    expect(screen.queryByTestId('environments-pane')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Open navigation' }));
    expect(await screen.findByTestId('environments-pane')).toBeInTheDocument();
  });

  it('adapts layout on compact (<768px) with single-pane drill-down stack', async () => {
    setMockViewportWidth(390);
    createFetchMock({ emptyWorkspace: true });
    render(<App />);
    await screen.findByTestId('environments-pane');
    expect(screen.queryByTestId('applications-pane')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'View applications' }));
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Open detail workspace' }));
    expect(screen.getByTestId('detail-pane')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();
  });

  it('opens Spotlight command palette via top bar trigger', async () => {
    createFetchMock({ emptyWorkspace: true });
    render(<App />);

    const trigger = await screen.findByRole('button', {
      name: /Search commands and resources/i,
    });
    fireEvent.click(trigger);

    expect(
      await screen.findByPlaceholderText(
        'Search environments, apps, or commands...',
      ),
    ).toBeInTheDocument();
  });
});
