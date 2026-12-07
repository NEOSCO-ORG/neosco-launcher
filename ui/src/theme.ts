import {
  createTheme,
  type CSSVariablesResolver,
  type MantineColorsTuple,
} from '@mantine/core';

export const OCEAN_TOKENS = {
  dark: {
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
  },
  light: {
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
  },
} as const;

const oceanScale: MantineColorsTuple = [
  '#e6f7ff',
  '#cceeff',
  '#99ddff',
  '#66ccff',
  '#38bdf8',
  '#0ea5e9',
  '#0284c7',
  '#0369a1',
  '#075985',
  '#0c4a6e',
];

export const oceanTheme = createTheme({
  primaryColor: 'ocean',
  primaryShade: { light: 6, dark: 4 },
  colors: {
    ocean: oceanScale,
  },
  fontFamily:
    "'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
  fontFamilyMonospace:
    "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
  headings: {
    fontFamily:
      "'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    fontWeight: '600',
  },
  defaultRadius: 'md',
  breakpoints: {
    xs: '36em',
    sm: '48em',
    md: '64em',
    lg: '80em',
    xl: '90em',
  },
});

export const oceanCssVariablesResolver: CSSVariablesResolver = () => ({
  variables: {
    '--font-sans':
      "'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    '--font-mono':
      "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    '--mantine-font-family': 'var(--font-sans)',
    '--mantine-font-family-monospace': 'var(--font-mono)',
    '--ocean-status-success': OCEAN_TOKENS.dark.status.success,
    '--ocean-status-warning': OCEAN_TOKENS.dark.status.warning,
    '--ocean-status-danger': OCEAN_TOKENS.dark.status.danger,
  },
  light: {
    '--ocean-canvas': OCEAN_TOKENS.light.canvas,
    '--ocean-surface': OCEAN_TOKENS.light.surface,
    '--ocean-surface-elevated': OCEAN_TOKENS.light.surfaceElevated,
    '--ocean-border': OCEAN_TOKENS.light.border,
    '--ocean-text': OCEAN_TOKENS.light.text,
    '--ocean-text-muted': OCEAN_TOKENS.light.muted,
    '--ocean-accent': OCEAN_TOKENS.light.accent,
    '--ocean-accent-alt': OCEAN_TOKENS.light.accentAlt,
    '--ocean-secondary': OCEAN_TOKENS.light.secondary,
    '--mantine-color-body': OCEAN_TOKENS.light.canvas,
    '--mantine-color-text': OCEAN_TOKENS.light.text,
    '--mantine-color-dimmed': OCEAN_TOKENS.light.muted,
    '--mantine-color-default': OCEAN_TOKENS.light.surface,
    '--mantine-color-default-hover': OCEAN_TOKENS.light.surfaceElevated,
    '--mantine-color-default-border': OCEAN_TOKENS.light.border,
  },
  dark: {
    '--ocean-canvas': OCEAN_TOKENS.dark.canvas,
    '--ocean-surface': OCEAN_TOKENS.dark.surface,
    '--ocean-surface-elevated': OCEAN_TOKENS.dark.surfaceElevated,
    '--ocean-border': OCEAN_TOKENS.dark.border,
    '--ocean-text': OCEAN_TOKENS.dark.text,
    '--ocean-text-muted': OCEAN_TOKENS.dark.muted,
    '--ocean-accent': OCEAN_TOKENS.dark.accent,
    '--ocean-accent-alt': OCEAN_TOKENS.dark.accentAlt,
    '--ocean-secondary': OCEAN_TOKENS.dark.secondary,
    '--mantine-color-body': OCEAN_TOKENS.dark.canvas,
    '--mantine-color-text': OCEAN_TOKENS.dark.text,
    '--mantine-color-dimmed': OCEAN_TOKENS.dark.muted,
    '--mantine-color-default': OCEAN_TOKENS.dark.surface,
    '--mantine-color-default-hover': OCEAN_TOKENS.dark.surfaceElevated,
    '--mantine-color-default-border': OCEAN_TOKENS.dark.border,
  },
});
