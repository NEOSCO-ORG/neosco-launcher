import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { LauncherApiClient } from './api/client';
import type { EnvironmentRecord } from './api/types';
import { ApplicationPane } from './components/ApplicationPane';
import { EnvironmentSettingsModal } from './components/EnvironmentSettingsModal';

function wrap(ui: ReactNode) {
  return render(
    <MantineProvider>
      <Notifications />
      {ui}
    </MantineProvider>,
  );
}

const ENV: EnvironmentRecord = {
  schemaVersion: '1',
  slug: 'demo',
  displayName: 'Demo',
  group: 'production',
  domains: ['demo.localhost'],
  channel: 'stable',
  canonicalDomainOnly: false,
  publicStatusVisible: true,
  desiredState: 'RUNNING',
};

describe('Add application form', () => {
  it('creates a local static site the engine can serve (releaseSource none + localPath)', async () => {
    const createApp = vi.fn(async (_slug: string, payload: { name: string }) => ({
      id: 'x',
      environment: 'demo',
      name: payload.name,
      kind: 'static',
      domains: [],
      settings: {},
      desiredState: 'RUNNING',
    }));
    const api = {
      createApp,
      listReleaseSources: vi.fn(async () => []),
    } as unknown as LauncherApiClient;
    wrap(
      <ApplicationPane
        api={api}
        envSlug="demo"
        apps={[]}
        statusesByAppId={{}}
        maintenanceByAppId={{}}
        selectedAppName={null}
        onSelectApp={() => {}}
        onRefresh={async () => {}}
      />,
    );
    fireEvent.click(screen.getByTestId('add-app-button'));
    fireEvent.change(await screen.findByLabelText(/Internal Name/), { target: { value: 'site' } });
    fireEvent.click(screen.getByRole('textbox', { name: /Application Kind/ }));
    fireEvent.click(await screen.findByRole('option', { name: /Static/, hidden: true }));
    const create = screen.getByRole('button', { name: /Create Application/ });
    expect(create).toBeDisabled(); // folder is required for a local site
    fireEvent.change(screen.getByLabelText(/Folder with the site files/), {
      target: { value: '/var/www/site' },
    });
    fireEvent.click(create);
    await waitFor(() => expect(createApp).toHaveBeenCalled());
    const payload = createApp.mock.calls[0]![1] as unknown as Record<string, unknown>;
    expect(payload.desiredState).toBe('RUNNING');
    expect(payload.settings).toMatchObject({ releaseSource: 'none', localPath: '/var/www/site' });
  });

  it('passes the allocated port to a local process via PORT by default', async () => {
    const createApp = vi.fn(async () => ({ id: 'y', name: 'api', kind: 'process' }));
    const api = {
      createApp,
      listReleaseSources: vi.fn(async () => []),
    } as unknown as LauncherApiClient;
    wrap(
      <ApplicationPane
        api={api}
        envSlug="demo"
        apps={[]}
        statusesByAppId={{}}
        maintenanceByAppId={{}}
        selectedAppName={null}
        onSelectApp={() => {}}
        onRefresh={async () => {}}
      />,
    );
    fireEvent.click(screen.getByTestId('add-app-button'));
    fireEvent.change(await screen.findByLabelText(/Internal Name/), { target: { value: 'api' } });
    fireEvent.change(screen.getByLabelText(/Command to run/), { target: { value: '/bin/sh' } });
    fireEvent.change(screen.getByLabelText(/Arguments/), {
      target: { value: '-c\nexec server' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create Application/ }));
    await waitFor(() => expect(createApp).toHaveBeenCalled());
    const payload = (createApp.mock.calls[0] as unknown[])[1] as Record<string, unknown>;
    expect(payload.settings).toMatchObject({
      releaseSource: 'none',
      executable: '/bin/sh',
      args: ['-c', 'exec server'],
      portEnv: 'PORT',
    });
  });
});

describe('Environment settings', () => {
  it('saves the full record and only deletes after typing the slug', async () => {
    const updateEnvironment = vi.fn(async () => ENV);
    const deleteEnvironment = vi.fn(async () => undefined);
    const api = { updateEnvironment, deleteEnvironment } as unknown as LauncherApiClient;
    wrap(
      <EnvironmentSettingsModal
        api={api}
        environment={ENV}
        apps={[]}
        onClose={() => {}}
        onChanged={async () => {}}
      />,
    );
    fireEvent.click(await screen.findByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(updateEnvironment).toHaveBeenCalled());
    expect(updateEnvironment.mock.calls[0]).toEqual([
      'demo',
      expect.objectContaining({ domains: ['demo.localhost'], publicStatusVisible: true }),
    ]);

    const del = screen.getByRole('button', { name: /Delete environment/ });
    expect(del).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Confirm environment slug'), {
      target: { value: 'demo' },
    });
    expect(del).toBeEnabled();
    fireEvent.click(del);
    await waitFor(() => expect(deleteEnvironment).toHaveBeenCalledWith('demo'));
  });
});

describe('LauncherApiClient.listBackups', () => {
  it('unwraps the engine response { backups, policy, keyStatus }', async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ backups: [{ id: 'b1' }], policy: {}, keyStatus: {} }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    try {
      const list = await new LauncherApiClient().listBackups('demo', 'db');
      expect(list).toEqual([{ id: 'b1' }]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
