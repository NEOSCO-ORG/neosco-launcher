import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';
import { setMockPrefersDark, setMockViewportWidth } from './test/setup';

describe('Neosco Launcher AppShell', () => {
  it('renders identity, empty workspace panes, and wide three-pane layout', () => {
    setMockViewportWidth(1440);
    render(<App />);

    expect(screen.getByText('Neosco Launcher')).toBeInTheDocument();
    expect(screen.getByText('No environments configured')).toBeInTheDocument();
    expect(screen.getByText('No applications to display')).toBeInTheDocument();
    expect(
      screen.getByText('Select an application to inspect details'),
    ).toBeInTheDocument();

    expect(screen.getByTestId('environments-pane')).toBeInTheDocument();
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();
    expect(screen.getByTestId('detail-pane')).toBeInTheDocument();
  });

  it('toggles Light, Dark, and System color schemes', () => {
    setMockPrefersDark(true);
    render(<App />);

    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'dark',
    );

    const lightRadio = screen.getByRole('radio', { name: 'Light' });
    fireEvent.click(lightRadio);
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'light',
    );

    const darkRadio = screen.getByRole('radio', { name: 'Dark' });
    fireEvent.click(darkRadio);
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'dark',
    );

    setMockPrefersDark(false);
    const systemRadio = screen.getByRole('radio', { name: 'System' });
    fireEvent.click(systemRadio);
    expect(document.documentElement).toHaveAttribute(
      'data-mantine-color-scheme',
      'light',
    );
  });

  it('supports collapsible environment rail at laptop viewport (1024-1279px)', () => {
    setMockViewportWidth(1120);
    render(<App />);

    expect(screen.getByTestId('environments-pane')).toBeInTheDocument();
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();
    expect(screen.getByTestId('detail-pane')).toBeInTheDocument();

    const toggleButton = screen.getByRole('button', {
      name: 'Collapse environment rail',
    });
    fireEvent.click(toggleButton);

    expect(screen.queryByTestId('environments-pane')).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Expand environment rail' }),
    ).toBeInTheDocument();
  });

  it('uses drawer navigation and full-width detail at tablet viewport (768-1023px)', async () => {
    setMockViewportWidth(900);
    render(<App />);

    expect(screen.queryByTestId('environments-pane')).not.toBeInTheDocument();
    expect(screen.getByTestId('detail-pane')).toBeInTheDocument();

    const drawerButton = screen.getByRole('button', {
      name: 'Open navigation drawer',
    });
    fireEvent.click(drawerButton);

    expect(
      await screen.findByTestId('environments-pane'),
    ).toBeInTheDocument();
    expect(
      await screen.findByTestId('applications-pane'),
    ).toBeInTheDocument();
  });

  it('uses single-pane stack navigation with back breadcrumbs on narrow viewports (<768px)', () => {
    setMockViewportWidth(390);
    render(<App />);

    expect(screen.getByTestId('environments-pane')).toBeInTheDocument();
    expect(screen.queryByTestId('applications-pane')).not.toBeInTheDocument();
    expect(screen.queryByTestId('detail-pane')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'View applications' }));
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', { name: 'Open detail workspace' }),
    );
    expect(screen.getByTestId('detail-pane')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByTestId('applications-pane')).toBeInTheDocument();
  });

  it('opens Spotlight command palette via top bar trigger', async () => {
    render(<App />);

    const trigger = screen.getByRole('button', {
      name: 'Open command palette',
    });
    fireEvent.click(trigger);

    expect(
      await screen.findByPlaceholderText(
        'Search environments, apps, or commands...',
      ),
    ).toBeInTheDocument();
  });
});
