import { DEFAULT_THEME, mergeMantineTheme } from '@mantine/core';
import { describe, expect, it } from 'vitest';
import {
  OCEAN_TOKENS,
  oceanCssVariablesResolver,
  oceanTheme,
} from './theme';

describe('Ocean theme tokens', () => {
  it('defines exact Dark Ocean hex tokens from SPEC §8', () => {
    expect(OCEAN_TOKENS.dark).toEqual({
      canvas: '#09131d',
      surface: '#0f1e2e',
      surfaceElevated: '#13263a',
      border: '#1c354f',
      text: '#e6f4fe',
      muted: '#89a8c4',
      accent: '#38bdf8',
      accentAlt: '#06b6d4',
      secondary: '#0284c7',
      status: {
        success: '#10b981',
        warning: '#f59e0b',
        danger: '#ef4444',
      },
    });
  });

  it('defines exact Light Ocean hex tokens from SPEC §8', () => {
    expect(OCEAN_TOKENS.light).toEqual({
      canvas: '#f4f9fc',
      surface: '#ffffff',
      surfaceElevated: '#eaf3f8',
      border: '#cfe0ec',
      text: '#0b1d2e',
      muted: '#4b6780',
      accent: '#0284c7',
      accentAlt: '#0891b2',
      secondary: '#0369a1',
      status: {
        success: '#10b981',
        warning: '#f59e0b',
        danger: '#ef4444',
      },
    });
  });

  it('resolves CSS variables for Dark/Light Ocean and self-hosted fonts', () => {
    const mergedTheme = mergeMantineTheme(DEFAULT_THEME, oceanTheme);
    const resolved = oceanCssVariablesResolver(mergedTheme);

    expect(resolved.variables['--font-sans']).toContain('Inter');
    expect(resolved.variables['--font-mono']).toContain('JetBrains Mono');
    expect(resolved.variables['--ocean-status-success']).toBe('#10b981');
    expect(resolved.variables['--ocean-status-warning']).toBe('#f59e0b');
    expect(resolved.variables['--ocean-status-danger']).toBe('#ef4444');

    expect(resolved.dark['--ocean-canvas']).toBe('#09131d');
    expect(resolved.dark['--ocean-surface']).toBe('#0f1e2e');
    expect(resolved.dark['--ocean-surface-elevated']).toBe('#13263a');
    expect(resolved.dark['--ocean-border']).toBe('#1c354f');
    expect(resolved.dark['--ocean-text']).toBe('#e6f4fe');
    expect(resolved.dark['--ocean-text-muted']).toBe('#89a8c4');
    expect(resolved.dark['--ocean-accent']).toBe('#38bdf8');
    expect(resolved.dark['--ocean-accent-alt']).toBe('#06b6d4');
    expect(resolved.dark['--ocean-secondary']).toBe('#0284c7');

    expect(resolved.light['--ocean-canvas']).toBe('#f4f9fc');
    expect(resolved.light['--ocean-surface']).toBe('#ffffff');
    expect(resolved.light['--ocean-surface-elevated']).toBe('#eaf3f8');
    expect(resolved.light['--ocean-border']).toBe('#cfe0ec');
    expect(resolved.light['--ocean-text']).toBe('#0b1d2e');
    expect(resolved.light['--ocean-text-muted']).toBe('#4b6780');
    expect(resolved.light['--ocean-accent']).toBe('#0284c7');
    expect(resolved.light['--ocean-accent-alt']).toBe('#0891b2');
  });

  it('aligns breakpoints with SPEC §8 responsive layout tiers', () => {
    expect(oceanTheme.breakpoints).toEqual({
      xs: '36em',
      sm: '48em',
      md: '64em',
      lg: '80em',
      xl: '90em',
    });
  });
});
