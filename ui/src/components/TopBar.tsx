import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Breadcrumbs,
  Button,
  Group,
  Kbd,
  SegmentedControl,
  Select,
  Text,
  Tooltip,
} from '@mantine/core';
import {
  ArrowLeft,
  LogOut,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Sun,
  Wrench,
} from 'lucide-react';
import type {
  ColorSchemeChoice,
  FleetNodeSummary,
  SessionInfo,
} from '../api/types';
import logoUrl from '../assets/logo.png';

interface TopBarProps {
  session: SessionInfo;
  activeNodeId: string;
  fleetNodes: FleetNodeSummary[];
  onSwitchNode: (nodeId: string) => void;
  breadcrumbItems: Array<{ label: string; onClick?: () => void }>;
  isToolsView: boolean;
  onToggleTools: () => void;
  onOpenSpotlight: () => void;
  colorChoice: ColorSchemeChoice;
  onChangeColorChoice: (next: ColorSchemeChoice) => void;
  onLogout: () => void;
  showRailToggle?: boolean;
  railCollapsed?: boolean;
  onToggleRail?: () => void;
  onOpenNavDrawer?: () => void;
  showDrawerTrigger?: boolean;
  compactBackLabel?: string | null;
  onCompactBack?: () => void;
}

function hostFromUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return rawUrl;
  }
}

export function TopBar({
  session,
  activeNodeId,
  fleetNodes,
  onSwitchNode,
  breadcrumbItems,
  isToolsView,
  onToggleTools,
  onOpenSpotlight,
  colorChoice,
  onChangeColorChoice,
  onLogout,
  showRailToggle,
  railCollapsed,
  onToggleRail,
  onOpenNavDrawer,
  showDrawerTrigger,
  compactBackLabel,
  onCompactBack,
}: TopBarProps) {
  const activeNode =
    activeNodeId === 'local'
      ? null
      : fleetNodes.find((n) => n.id === activeNodeId) ?? null;

  const switcherData = [
    { value: 'local', label: 'Local Launcher' },
    ...fleetNodes.map((n) => ({
      value: n.id,
      label: `${n.displayName} (${hostFromUrl(n.url)})`,
    })),
  ];

  return (
    <Box component="header" className="ocean-header" data-testid="top-bar">
      <Group h={60} px="md" justify="space-between" wrap="nowrap" gap="sm">
        <Group gap="sm" wrap="nowrap" miw={0}>
          {showDrawerTrigger && (
            <ActionIcon
              variant="subtle"
              size="lg"
              aria-label="Open navigation"
              onClick={onOpenNavDrawer}
            >
              <PanelLeftOpen size={18} />
            </ActionIcon>
          )}

          {compactBackLabel && onCompactBack && (
            <Button
              variant="subtle"
              size="xs"
              mih={40}
              leftSection={<ArrowLeft size={14} />}
              onClick={onCompactBack}
              data-testid="compact-back-button"
            >
              {compactBackLabel}
            </Button>
          )}

          {showRailToggle && onToggleRail && (
            <Tooltip
              label={
                railCollapsed
                  ? 'Show environments rail'
                  : 'Collapse environments rail'
              }
            >
              <ActionIcon
                variant="subtle"
                size="md"
                aria-label="Toggle environments rail"
                onClick={onToggleRail}
                data-testid="toggle-env-rail"
              >
                {railCollapsed ? (
                  <PanelLeftOpen size={17} />
                ) : (
                  <PanelLeftClose size={17} />
                )}
              </ActionIcon>
            </Tooltip>
          )}

          <Group gap="xs" wrap="nowrap">
            <img
              src={logoUrl}
              alt="Neosco Launcher logo"
              width={24}
              height={24}
              style={{ borderRadius: 4, display: 'block', flexShrink: 0 }}
            />
            <Text fw={700} size="sm" style={{ whiteSpace: 'nowrap' }}>
              Neosco Launcher
            </Text>
          </Group>

          <Select
            aria-label="Launcher Switcher"
            data-testid="launcher-switcher"
            size="xs"
            w={210}
            leftSection={<Server size={13} />}
            value={activeNodeId}
            onChange={(val) => onSwitchNode(val ?? 'local')}
            data={switcherData}
            allowDeselect={false}
          />

          <Breadcrumbs separator="/" visibleFrom="md" data-testid="top-breadcrumb">
            {breadcrumbItems.map((item, idx) => (
              <Text
                key={`${item.label}-${idx}`}
                size="xs"
                fw={idx === breadcrumbItems.length - 1 ? 600 : 400}
                c={item.onClick ? 'ocean' : 'dimmed'}
                style={{
                  cursor: item.onClick ? 'pointer' : 'default',
                  whiteSpace: 'nowrap',
                }}
                onClick={item.onClick}
              >
                {item.label}
              </Text>
            ))}
          </Breadcrumbs>
        </Group>

        <Group gap="xs" wrap="nowrap">
          <Button
            variant="default"
            size="xs"
            mih={34}
            leftSection={<Search size={14} />}
            rightSection={
              <Kbd size="xs" visibleFrom="sm">
                Ctrl+K
              </Kbd>
            }
            onClick={onOpenSpotlight}
            aria-label="Search commands and resources"
          >
            <Text size="xs" visibleFrom="sm">
              Search
            </Text>
          </Button>

          <SegmentedControl
            size="xs"
            aria-label="Color scheme"
            value={colorChoice}
            onChange={(value) =>
              onChangeColorChoice(value as ColorSchemeChoice)
            }
            data={[
              {
                value: 'light',
                label: (
                  <Tooltip label="Light Ocean">
                    <Sun size={14} aria-label="Light theme" />
                  </Tooltip>
                ),
              },
              {
                value: 'dark',
                label: (
                  <Tooltip label="Dark Ocean">
                    <Moon size={14} aria-label="Dark theme" />
                  </Tooltip>
                ),
              },
              {
                value: 'auto',
                label: (
                  <Tooltip label="System auto-sync">
                    <Monitor size={14} aria-label="System theme" />
                  </Tooltip>
                ),
              },
            ]}
          />

          <Button
            variant={isToolsView ? 'filled' : 'light'}
            color="ocean"
            size="xs"
            mih={34}
            leftSection={<Wrench size={14} />}
            onClick={onToggleTools}
            data-testid="nav-tools-button"
          >
            Tools
          </Button>

          {session.authenticated && session.authMode === 'password' && (
            <Tooltip label="Sign out">
              <ActionIcon
                variant="subtle"
                color="gray"
                size="md"
                aria-label="Sign out"
                onClick={onLogout}
              >
                <LogOut size={16} />
              </ActionIcon>
            </Tooltip>
          )}
        </Group>
      </Group>

      {activeNode && (
        <Alert
          color="cyan"
          variant="filled"
          radius={0}
          py={6}
          px="md"
          data-testid="remote-context-banner"
        >
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Group gap="xs">
              <Badge color="dark" variant="filled" size="xs">
                REMOTE NODE
              </Badge>
              <Text size="xs" fw={600}>
                Managing: {activeNode.displayName} — {hostFromUrl(activeNode.url)}
              </Text>
            </Group>
            <Button
              size="compact-xs"
              variant="white"
              color="dark"
              onClick={() => onSwitchNode('local')}
            >
              Return to Local
            </Button>
          </Group>
        </Alert>
      )}
    </Box>
  );
}
