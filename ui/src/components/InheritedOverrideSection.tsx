import {
  Badge,
  Box,
  Card,
  Group,
  Stack,
  Switch,
  Text,
} from '@mantine/core';
import type { ReactNode } from 'react';

interface InheritedOverrideSectionProps {
  title: string;
  description?: string;
  inheritedFromLabel: 'Global' | 'Environment';
  overrideEnabled: boolean;
  onToggleOverride: (enabled: boolean) => void | Promise<void>;
  readOnlyPreview: ReactNode;
  children: ReactNode;
  disabled?: boolean;
}

/**
 * Displays inherited configuration read-only behind an explicit
 * "Override inherited settings" toggle, showing an origin badge and cleanly
 * reverting to inherited defaults when turned off.
 */
export function InheritedOverrideSection({
  title,
  description,
  inheritedFromLabel,
  overrideEnabled,
  onToggleOverride,
  readOnlyPreview,
  children,
  disabled,
}: InheritedOverrideSectionProps) {
  return (
    <Card withBorder p="md" className="ocean-pane-elevated">
      <Stack gap="sm">
        <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
          <Box style={{ flex: 1, minWidth: 200 }}>
            <Group gap="xs" align="center">
              <Text fw={600} size="sm">
                {title}
              </Text>
              <Badge
                size="xs"
                variant="light"
                color={overrideEnabled ? 'ocean' : 'gray'}
              >
                {overrideEnabled
                  ? 'Overridden at this scope'
                  : `Inherited from ${inheritedFromLabel}`}
              </Badge>
            </Group>
            {description && (
              <Text size="xs" c="dimmed" mt={2}>
                {description}
              </Text>
            )}
          </Box>

          <Switch
            label="Override inherited settings"
            checked={overrideEnabled}
            disabled={disabled}
            onChange={(event) => {
              void onToggleOverride(event.currentTarget.checked);
            }}
          />
        </Group>

        {overrideEnabled ? (
          <Box>{children}</Box>
        ) : (
          <Box
            p="sm"
            style={{
              borderRadius: 'var(--mantine-radius-sm)',
              border: '1px dashed var(--ocean-border)',
              opacity: 0.9,
            }}
            data-testid="inherited-readonly-preview"
          >
            {readOnlyPreview}
          </Box>
        )}
      </Stack>
    </Card>
  );
}
